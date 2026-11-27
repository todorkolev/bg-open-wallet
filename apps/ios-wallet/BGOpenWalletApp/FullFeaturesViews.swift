import CoreImage
import CoreImage.CIFilterBuiltins
import IOSWalletCore
import SwiftUI
import UniformTypeIdentifiers
import UIKit

struct FullFeaturesView: View {
    let model: WalletViewModel
    @Environment(\.walletLanguage) private var language

    var body: some View {
        WalletPage {
            WalletSectionTitle("full.title")
            if !model.state.snapshot.isActive && model.state.mode == .demo {
                WalletStatus(key: "error.ACTIVATION_PENDING", icon: "lock")
                WalletAction(key: "activation.start") { model.open(.activation) }
            }
            ForEach(FullFeature.allCases, id: \.self) { feature in
                WalletCard {
                    WalletRow(key: "full." + feature.rawValue, icon: icon(feature)) { model.open(.feature(feature)) }
                    WalletLabel("full." + feature.rawValue + ".detail").font(.subheadline).foregroundStyle(.secondary)
                }
            }
        }
        .navigationTitle(walletText("full.title", language))
        .navigationBarTitleDisplayMode(.inline)
    }

    private func icon(_ feature: FullFeature) -> String {
        switch feature {
        case .issuers: "building.columns"
        case .peer: "qrcode.viewfinder"
        case .agePredicate: "checkmark.seal"
        case .payment: "creditcard"
        case .browser: "safari"
        case .secondDevice: "iphone.gen3"
        case .migration: "arrow.left.arrow.right.square"
        }
    }
}

struct FullFeatureView: View {
    let model: WalletViewModel
    let feature: FullFeature
    @Environment(\.walletLanguage) private var language

    var body: some View {
        if feature == .browser {
            DisclosureConsentView(model: model, browserOnly: true)
        } else {
            WalletPage {
                WalletSectionTitle("full." + feature.rawValue)
                WalletLabel("full." + feature.rawValue + ".detail").foregroundStyle(.secondary)
                switch feature {
                case .issuers: IssuerPickerView(model: model)
                case .peer: PeerExchangeView(model: model)
                case .agePredicate: AgePredicateView(model: model)
                case .payment: PaymentSCAView(model: model)
                case .secondDevice: SecondDeviceView(model: model)
                case .migration: MigrationView(model: model)
                case .browser: EmptyView()
                }
                WalletProblem(model: model)
            }
            .navigationTitle(walletText("full." + feature.rawValue, language))
            .navigationBarTitleDisplayMode(.inline)
        }
    }
}

private struct IssuerPickerView: View {
    let model: WalletViewModel
    @Environment(\.walletLanguage) private var language
    @State private var issuers: [FullIssuer] = []
    @State private var selected: FullIssuer?
    @State private var mode = MembershipMode.immediate
    @State private var progress: MembershipProgress?

    var body: some View {
        WalletCard {
            WalletAction(key: "issuer.refresh", icon: "arrow.clockwise", prominent: false, disabled: model.state.busy) {
                Task { await load() }
            }
            ForEach(issuers, id: \.self) { issuer in
                WalletRow(key: "issuer." + issuer.rawValue, icon: issuer == selected ? "checkmark.circle.fill" : "building.columns") {
                    progress = nil
                    selected = issuer
                    model.clearIssue()
                    if issuer == .crossBorder {
                        Task { await model.perform { try await $0.startMembership(issuer: issuer, mode: .immediate) } }
                    }
                }
                .accessibilityAddTraits(issuer == selected ? .isSelected : [])
                Text(issuer.authority).font(.caption).foregroundStyle(.secondary)
            }
            if let selected, selected != .crossBorder {
                Picker(walletText("issuer.mode", language), selection: $mode) {
                    ForEach(MembershipMode.allCases, id: \.self) { mode in WalletLabel("issuer.mode." + mode.rawValue).tag(mode) }
                }
                WalletAction(key: "issuer.issue", disabled: model.state.busy || progress?.pending == true) {
                    Task { progress = await model.perform { try await $0.startMembership(issuer: selected, mode: mode) } }
                }
            }
            if let progress {
                if progress.pending {
                    WalletStatus(key: "issuer.pending", icon: "clock")
                    WalletAction(key: "issuer.finish", disabled: model.state.busy) {
                        Task { self.progress = await model.perform { try await $0.finishMembership(reference: progress.reference) } }
                    }
                } else {
                    WalletStatus(key: "status.issued", icon: "checkmark.circle")
                    WalletField(key: "field.issuedCount", value: progress.count.formatted())
                }
            }
        }
        .task { await load() }
    }

    private func load() async {
        issuers = await model.perform { try await $0.issuers() } ?? []
        if let selected, !issuers.contains(selected) { self.selected = nil }
    }
}

private struct PeerExchangeView: View {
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
            WalletAction(key: "peer.holder", icon: "qrcode", disabled: model.state.busy) {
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
                WalletDecision(allow: confirmed && trust == .current && !model.state.busy,
                               didDeny: { authorize(engagement, allow: false) },
                               didAllow: { authorize(engagement, allow: true) })
                    .disabled(model.state.busy)
            }
            WalletAction(key: "peer.verifier", icon: "qrcode.viewfinder", prominent: false, disabled: model.state.busy) {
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

private struct AgePredicateView: View {
    let model: WalletViewModel
    @State private var request: AgePredicateRequest?
    @State private var approved = false
    @State private var result: AgePredicateProof?

    var body: some View {
        WalletCard {
            WalletField(key: "field.profile", value: AgePredicateRequest.profile)
            WalletField(key: "field.predicate", value: AgePredicateRequest.name)
            WalletAction(key: "age.begin", disabled: model.state.busy) {
                approved = false
                result = nil
                Task { request = await model.perform { try await $0.beginAgePredicate() } }
            }
            if let request {
                Toggle(isOn: $approved) { WalletLabel("claim.age_at_least_18_v1") }
                WalletDecision(allow: approved && !model.state.busy, didDeny: { finish(request, consent: false) },
                               didAllow: { finish(request, consent: true) })
                    .disabled(model.state.busy)
            }
            if result?.satisfied == true {
                WalletStatus(key: "age.satisfied", icon: "checkmark.shield")
                WalletLabel("age.fixture")
            }
        }
    }

    private func finish(_ request: AgePredicateRequest, consent: Bool) {
        Task {
            let outcome = await model.perform { try await $0.finishAgePredicate(id: request.id, consent: consent) }
            result = outcome ?? nil
            self.request = nil
        }
    }
}

private struct PaymentSCAView: View {
    let model: WalletViewModel
    @Environment(\.walletLanguage) private var language
    @State private var type = PaymentType.payment
    @State private var scenario = PaymentScenario.signed
    @State private var status = PaymentStatus.current
    @State private var review: PaymentReview?
    @State private var authorization: PaymentAuthorization?
    @State private var outcome: PaymentOutcome?
    @State private var pin = ""
    @State private var confirmedUnsigned = false

    var body: some View {
        WalletCard {
            Picker(walletText("payment.type", language), selection: $type) {
                ForEach(PaymentType.allCases, id: \.self) { type in WalletLabel("payment.type." + type.rawValue).tag(type) }
            }
            Picker(walletText("payment.scenario", language), selection: $scenario) {
                ForEach(PaymentScenario.allCases, id: \.self) { scenario in WalletLabel("payment.scenario." + scenario.rawValue).tag(scenario) }
            }
            WalletAction(key: "payment.review", disabled: model.state.busy) { prepare() }
            if let review, authorization == nil {
                WalletField(key: "field.reference", value: review.id)
                ForEach(review.fields.keys.sorted(), id: \.self) { name in
                    WalletField(key: "payment.field." + name, value: review.fields[name] ?? "")
                }
                if review.unsigned {
                    Toggle(isOn: $confirmedUnsigned) { WalletLabel("payment.unsignedConfirm") }
                }
                SecureField(walletText("payment.pin", language), text: $pin)
                    .keyboardType(.numberPad).textContentType(nil)
                    .accessibilityIdentifier("payment-pin")
                WalletLabel("payment.demoPIN").font(.caption).foregroundStyle(.secondary)
                WalletAction(key: "payment.authenticate", icon: "lock.shield",
                             disabled: model.state.busy || pin.count != 6 || (review.unsigned && !confirmedUnsigned)) {
                    authenticate(review)
                }
                WalletAction(key: "action.cancel", prominent: false, disabled: model.state.busy) {
                    Task {
                        if await model.perform({ try await $0.cancelPayment(reviewID: review.id) }) != nil {
                            self.review = nil
                            pin = ""
                            confirmedUnsigned = false
                        }
                    }
                }
            }
            if let authorization, outcome == .walletAuthenticated {
                WalletStatus(key: "payment.authenticated", icon: "checkmark.shield")
                Picker(walletText("payment.status", language), selection: $status) {
                    ForEach(PaymentStatus.allCases, id: \.self) { state in WalletLabel("payment.status." + state.rawValue).tag(state) }
                }
                WalletAction(key: "payment.verify", disabled: model.state.busy) {
                    Task { if let result = await model.perform({ try await $0.acceptPayment(authorization, status: status) }) { outcome = result } }
                }
            } else if let outcome {
                switch outcome {
                case .verifierAccepted: WalletStatus(key: "payment.accepted", icon: "checkmark.circle")
                case let .verifierRefused(status):
                    WalletStatus(key: "payment.refused", icon: "exclamationmark.circle")
                    WalletLabel("payment.status." + status.rawValue)
                case .walletAuthenticated: EmptyView()
                }
            }
        }
        .onDisappear { pin = "" }
    }

    private func prepare() {
        confirmedUnsigned = false
        pin = ""
        authorization = nil
        outcome = nil
        Task { review = await model.perform { try await $0.beginPayment(type: type, scenario: scenario) } }
    }

    private func authenticate(_ review: PaymentReview) {
        let suppliedPIN = Data(pin.utf8)
        pin = ""
        Task {
            authorization = await model.perform { gateway in
                let proof = try await SecureEnclaveOperationFacade.authorize(
                    challenge: review.id, reason: walletText("payment.authenticate", language)
                )
                return try await gateway.authorizePayment(review: review, possession: proof, pin: suppliedPIN,
                                                          unsignedConfirmed: confirmedUnsigned)
            }
            outcome = authorization?.outcome
        }
    }
}

private struct SecondDeviceView: View {
    let model: WalletViewModel
    @Environment(\.walletLanguage) private var language
    @State private var challenge: SecondDeviceEnrollment?
    @State private var recovery = false

    var body: some View {
        WalletCard {
            WalletField(key: "field.units", value: model.state.snapshot.units.count.formatted() + " / 2")
            ForEach(model.state.snapshot.units) { unit in
                WalletField(key: "field.unitKey", value: unit.keyDigest)
            }
            WalletAction(key: "device.begin", icon: "iphone.gen3", disabled: model.state.busy || model.state.snapshot.units.count >= 2) {
                recovery = false
                Task { challenge = await model.perform { try await $0.beginSecondDevice() } }
            }
            if let challenge {
                Toggle(isOn: $recovery) { WalletLabel("device.recovery") }
                WalletAction(key: "device.enroll", disabled: !recovery || model.state.busy) {
                    Task {
                        if await model.perform({ gateway in
                            let evidence = try await SecureEnclaveOperationFacade.authorize(
                                challenge: challenge.challenge, reason: walletText("device.enroll", language)
                            )
                            try await gateway.enrollSecondDevice(challenge: challenge.challenge, evidence: evidence, confirmedRecovery: recovery)
                        }) != nil { self.challenge = nil }
                    }
                }
            }
            WalletRow(key: "full.migration", icon: "arrow.left.arrow.right.square") { model.open(.feature(.migration)) }
        }
    }
}

private struct MigrationView: View {
    let model: WalletViewModel
    @Environment(\.walletLanguage) private var language
    @State private var choices: [String: MigrationChoice] = [:]
    @State private var password = ""
    @State private var importPassword = ""
    @State private var output: JWEFile?
    @State private var ownerDigest = ""
    @State private var expectedDigest = ""
    @State private var saving = false
    @State private var importing = false
    @State private var saved = false
    @State private var results: [MigrationImportedItem] = []

    var body: some View {
        WalletCard {
            WalletSectionTitle("migration.export")
            WalletLabel("migration.selection")
            ForEach(model.state.snapshot.documents) { document in
                Picker(walletText("credential." + document.kind.rawValue, language), selection: Binding(
                    get: { choices[document.id] }, set: { choices[document.id] = $0 }
                )) {
                    WalletLabel("migration.skip").tag(Optional<MigrationChoice>.none)
                    WalletLabel("migration.metadata").tag(Optional(MigrationChoice.metadataAndReissue))
                    if document.kind == .membership && document.count == 1 {
                        WalletLabel("migration.transfer").tag(Optional(MigrationChoice.fullTransfer))
                    }
                }
            }
            SecureField(walletText("field.passphrase", language), text: $password).textContentType(.newPassword)
            WalletAction(key: "migration.authorize", icon: "lock.shield",
                         disabled: password.count < 14 || choices.isEmpty || model.state.busy) { exportFile() }
            if !ownerDigest.isEmpty {
                WalletField(key: "migration.ownerDigest", value: ownerDigest).textSelection(.enabled)
                WalletLabel("migration.ownerDigest.detail").font(.caption)
            }
            if saved { WalletStatus(key: "file.saved", icon: "checkmark.circle") }
        }
        WalletCard {
            WalletSectionTitle("migration.import")
            WalletLabel("migration.import.detail")
            TextField(walletText("migration.ownerDigest", language), text: $expectedDigest)
                .textInputAutocapitalization(.never).autocorrectionDisabled()
                .accessibilityIdentifier("migration-owner-digest")
            SecureField(walletText("field.passphrase", language), text: $importPassword)
            WalletAction(key: "migration.open", icon: "folder",
                         disabled: expectedDigest.utf8.count != 64 || importPassword.count < 14 || model.state.busy) {
                importing = true
            }
            ForEach(results, id: \.position) { item in
                Divider()
                WalletField(key: "field.disposition", value: walletText("disposition." + item.disposition.rawValue, language))
                if let reason = item.reason { WalletLabel("error." + reason.rawValue) }
            }
        }
        .fileExporter(isPresented: $saving, document: output, contentType: .data, defaultFilename: "wallet-migration.jwe") { result in
            if case .success = result { saved = true }
            output = nil
        }
        .fileImporter(isPresented: $importing, allowedContentTypes: [.data]) { result in
            if case let .success(url) = result { importFile(url) }
        }
        .onDisappear { password = ""; importPassword = "" }
    }

    private func exportFile() {
        let chosen = choices
        let passphrase = Data(password.utf8)
        password = ""
        saved = false
        Task {
            if let packet = await model.perform({ gateway in
                let proof = try await SecureEnclaveOperationFacade.authorize(
                    challenge: WalletAuthorizationScope.migration(chosen), reason: walletText("migration.authorize", language)
                )
                return try await gateway.exportMigration(choices: chosen, passphrase: passphrase, authorization: proof)
            }) {
                ownerDigest = packet.ownerLock.objectSHA256
                output = JWEFile(bytes: packet.encryptedBytes)
                saving = true
            }
        }
    }

    private func importFile(_ url: URL) {
        let passphrase = Data(importPassword.utf8)
        importPassword = ""
        let expected = expectedDigest
        results = []
        Task {
            if let result = await model.perform({ gateway in
                let accessed = url.startAccessingSecurityScopedResource()
                defer { if accessed { url.stopAccessingSecurityScopedResource() } }
                let file = try FileHandle(forReadingFrom: url)
                defer { try? file.close() }
                let compact = try file.read(upToCount: TS10Migration.maximumBytes + 1) ?? Data()
                guard compact.count <= TS10Migration.maximumBytes else { throw MigrationReason.tooLarge }
                let lock = try MigrationOwnerLock(profileID: TS10Migration.profileID, schemaSHA256: TS10Migration.schemaDigest,
                                                  objectSHA256: expected)
                return try await gateway.importMigration(compact: compact, lock: lock, passphrase: passphrase)
            }) { results = result.items }
        }
    }
}
