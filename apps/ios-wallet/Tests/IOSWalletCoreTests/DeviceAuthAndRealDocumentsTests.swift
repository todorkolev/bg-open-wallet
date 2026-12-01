import Foundation
import Testing
@testable import IOSWalletCore

private let testClockDate = Date(timeIntervalSince1970: 1_800_000_000)

@Test func confirmPaymentWithDeviceProducesDistinctAMRAndValidKBJWTSignatureAndBinding() async throws {
    var flow = try PaymentFlow()

    // 1. Biometric device authentication -> amr == ["pop", "bio"]
    let bioReview = try flow.begin(.payment, scenario: .signed, now: testClockDate)
    let expectedBioHash = try #require(flow.pendingTransactionHash)
    let bioAuth = try flow.confirmPaymentWithDevice(
        bioReview,
        authKind: .biometric,
        hasPossession: true,
        unsignedConfirmed: false,
        now: testClockDate
    )
    #expect(bioAuth.reviewID == bioReview.id)
    #expect(bioAuth.authKind == .biometric)
    let bioClaims = try WalletFixtureJWS.verify(bioAuth.token, type: "kb+jwt", key: flow.possessionPublicKey)
    #expect(try CanonicalJSON.strings(bioClaims, "amr") == ["pop", "bio"])
    #expect(bioClaims["transaction_id"] as? String == bioReview.id)
    #expect(try CanonicalJSON.strings(bioClaims, "transaction_data_hashes") == [expectedBioHash])
    #expect(bioClaims["aud"] as? String == "https://payment.rp.bg-open-wallet.test")
    #expect(try CanonicalJSON.integer(bioClaims, "exp") == Int(bioReview.expires.timeIntervalSince1970))
    var replay: [String: Date] = [:]
    let bioOutcome = try flow.accept(bioAuth, status: .current, replay: replay, now: testClockDate) { replay = $0 }
    #expect(bioOutcome == .verifierAccepted)
    #expect(throws: WalletIssue.duplicateJTI) {
        _ = try flow.accept(bioAuth, status: .current, replay: replay, now: testClockDate) { _ in }
    }

    // 2. Device passcode authentication -> amr == ["pop", "pin"]
    let credReview = try flow.begin(.eMandate, scenario: .unsigned, now: testClockDate)
    let expectedCredHash = try #require(flow.pendingTransactionHash)
    #expect(throws: WalletIssue.unsignedConfirmation) {
        _ = try flow.confirmPaymentWithDevice(
            credReview, authKind: .deviceCredential, hasPossession: true, unsignedConfirmed: false, now: testClockDate
        )
    }
    #expect(throws: WalletIssue.missingFactor) {
        _ = try flow.confirmPaymentWithDevice(
            credReview, authKind: .deviceCredential, hasPossession: false, unsignedConfirmed: true, now: testClockDate
        )
    }
    let credAuth = try flow.confirmPaymentWithDevice(
        credReview,
        authKind: .deviceCredential,
        hasPossession: true,
        unsignedConfirmed: true,
        now: testClockDate
    )
    #expect(credAuth.reviewID == credReview.id)
    #expect(credAuth.authKind == .deviceCredential)
    let credClaims = try WalletFixtureJWS.verify(credAuth.token, type: "kb+jwt", key: flow.possessionPublicKey)
    #expect(try CanonicalJSON.strings(credClaims, "amr") == ["pop", "pin"])
    #expect(credClaims["transaction_id"] as? String == credReview.id)
    #expect(try CanonicalJSON.strings(credClaims, "transaction_data_hashes") == [expectedCredHash])
    let credOutcome = try flow.accept(credAuth, status: .current, replay: replay, now: testClockDate) { replay = $0 }
    #expect(credOutcome == .verifierAccepted)

    // 3. Altered transaction & expired review are rejected
    let expiredReview = try flow.begin(.loginRisk, scenario: .signed, now: testClockDate)
    #expect(throws: WalletIssue.requestExpired) {
        _ = try flow.confirmPaymentWithDevice(
            expiredReview, authKind: .biometric, hasPossession: true, unsignedConfirmed: false,
            now: expiredReview.expires
        )
    }
    let genuine = try flow.begin(.accountAccess, scenario: .signed, now: testClockDate)
    let altered = PaymentReview(id: genuine.id, type: genuine.type, fields: ["amount": "9999"], unsigned: false, expires: genuine.expires)
    #expect(throws: WalletIssue.alteredPayment) {
        _ = try flow.confirmPaymentWithDevice(
            altered, authKind: .biometric, hasPossession: true, unsignedConfirmed: false, now: testClockDate
        )
    }
}

@Test @MainActor func gatewayAndViewModelConfirmPaymentWithDeviceAcrossAuthKinds() async throws {
    let gateway = try SyntheticDemoGateway(clock: { testClockDate })
    let signer = try await activate(gateway)
    let model = WalletViewModel(demo: gateway, live: gateway)

    for authKind in PaymentDeviceAuthKind.allCases {
        let review = try await gateway.beginPayment(type: .payment, scenario: .signed)
        let proof = try await signer.authorize(.payment(review.id), on: gateway)
        let auth = try #require(await model.confirmPaymentWithDevice(review: review, authKind: authKind, authorization: proof))
        #expect(auth.reviewID == review.id)
        #expect(auth.authKind == authKind)
        let pubKey = await gateway.payment.possessionPublicKey
        let claims = try WalletFixtureJWS.verify(auth.token, type: "kb+jwt", key: pubKey)
        #expect(try CanonicalJSON.strings(claims, "amr") == authKind.amr)
        #expect(claims["transaction_id"] as? String == review.id)
        #expect(try await gateway.acceptPayment(auth, status: .current) == .verifierAccepted)
    }
}

@Test func pidFixtureCarriesAllRealBulgarianFieldsAndMinimizesOnlineDisclosure() async throws {
    let gateway = try SyntheticDemoGateway(clock: { testClockDate })
    try await activate(gateway)
    try await issuePID(gateway)

    let snapshot = await gateway.snapshot()
    let pid = try #require(snapshot.documents.first(where: { $0.kind == .pid }))
    let claims = try #require(snapshot.documentClaims[pid.id])
    #expect(Set(claims.keys) == DemoPIDIssuer.allClaims)
    #expect(claims["family_name"] == .text("Петров"))
    #expect(claims["given_name"] == .text("Иван Георгиев"))
    #expect(claims["personal_administrative_number"] == .text("9099990001"))
    #expect(claims["birth_date"] == .text("1990-05-14"))
    #expect(claims["birth_place"] == .text("София, България"))
    #expect(claims["nationality"] == .text("BG"))
    #expect(claims["sex"] == .text("M"))
    #expect(claims["resident_address"] == .text("гр. София, бул. Витоша 1"))
    #expect(claims["document_number"] == .text("648219034"))
    #expect(claims["issuance_date"] == .text("2025-05-14"))
    #expect(claims["expiry_date"] == .text("2035-05-14"))
    #expect(claims["issuing_authority"] == .text("МВР София"))
    #expect(claims["issuing_country"] == .text("BG"))

    // Online PID selective disclosure must disclose ONLY the 3 requested claims — never over-disclose.
    let consent = try await gateway.requestDisclosure(.standard)
    #expect(Set(consent.claims.keys) == ["family_name", "given_name", "personal_administrative_number"])
    #expect(consent.claims["birth_date"] == nil)
    #expect(consent.claims["resident_address"] == nil)
    #expect(consent.claims["document_number"] == nil)
    #expect(try await gateway.decideDisclosure(id: consent.id, selected: Set(consent.claims.keys), allow: true))
}

@Test func bulgarianClaimDisplayTransliteratesForEnglishAndPreservesCyrillicForBulgarian() {
    #expect(WalletClaimDisplay.format(name: "family_name", value: .text("Петров"), locale: .bg) == "Петров")
    #expect(WalletClaimDisplay.format(name: "family_name", value: .text("Петров"), locale: .en) == "Petrov")

    #expect(WalletClaimDisplay.format(name: "given_name", value: .text("Иван Георгиев"), locale: .bg) == "Иван Георгиев")
    #expect(WalletClaimDisplay.format(name: "given_name", value: .text("Иван Георгиев"), locale: .en) == "Ivan Georgiev")

    #expect(WalletClaimDisplay.format(name: "birth_place", value: .text("София, България"), locale: .bg) == "София, България")
    #expect(WalletClaimDisplay.format(name: "birth_place", value: .text("София, България"), locale: .en) == "Sofia, Bulgaria")

    #expect(WalletClaimDisplay.format(name: "resident_address", value: .text("гр. София, бул. Витоша 1"), locale: .bg) == "гр. София, бул. Витоша 1")
    #expect(WalletClaimDisplay.format(name: "resident_address", value: .text("гр. София, бул. Витоша 1"), locale: .en) == "bul. Vitosha 1, Sofia")

    #expect(WalletClaimDisplay.format(name: "issuing_authority", value: .text("МВР София"), locale: .bg) == "МВР София")
    #expect(WalletClaimDisplay.format(name: "issuing_authority", value: .text("МВР София"), locale: .en) == "Ministry of Interior — Sofia")

    #expect(WalletClaimDisplay.format(name: "authentic_source", value: .text("BG-NHIF-1000"), locale: .bg) == "1000 · НЗОК")
    #expect(WalletClaimDisplay.format(name: "authentic_source", value: .text("BG-NHIF-1000"), locale: .en) == "1000 · NHIF")

    #expect(WalletClaimDisplay.format(name: "sex", value: .text("M"), locale: .bg) == "Мъж")
    #expect(WalletClaimDisplay.format(name: "sex", value: .text("M"), locale: .en) == "Male")

    #expect(WalletClaimDisplay.transliterateBulgarian("ГЕОРГИЕВИЧ") == "GEORGIEVICH")
    #expect(WalletClaimDisplay.transliterateBulgarian("Пловдив, България") == "Plovdiv, Bulgaria")
    #expect(WalletClaimDisplay.transliterateBulgarian("БЪЛГАРИЯ") == "BULGARIA")
    #expect(WalletClaimDisplay.transliterateBulgarian("българия") == "bulgaria")
    #expect(WalletClaimDisplay.transliterateBulgarian("СОФИЯ") == "SOFIA")
    #expect(WalletClaimDisplay.transliterateBulgarian("ЩЪРКЕЛ") == "SHTARKEL")
    #expect(WalletClaimDisplay.transliterateBulgarian("Щъркел") == "Shtarkel")
    #expect(WalletClaimDisplay.format(name: "birth_place", value: .text("Пловдив, България"), locale: .en) == "Plovdiv, Bulgaria")
}

@Test @MainActor func paymentDeviceAuthPolicyReportsDeviceCredentialOnPasscodeFallbackAndPropagatesCancellation() async throws {
    final class FakeAuthContext {
        let label: String
        init(_ label: String) { self.label = label }
    }

    // 1. Biometric succeeds -> .biometric (["pop", "bio"]) and device credential fallback is never invoked.
    var fallbackCalled = false
    let bioResult = try await PaymentDeviceAuthPolicy.authenticate(
        biometricsReady: true,
        deviceCredentialReady: true,
        evaluateBiometrics: { .succeeded(FakeAuthContext("bio-ctx")) },
        evaluateDeviceCredential: {
            fallbackCalled = true
            return .succeeded(FakeAuthContext("pin-ctx"))
        }
    )
    #expect(bioResult.authKind == .biometric)
    #expect(bioResult.authKind.amr == ["pop", "bio"])
    #expect(bioResult.context.label == "bio-ctx")
    #expect(!fallbackCalled)

    // 2. Biometric falls back to passcode (userFallback / biometryLockout) -> fresh context, ALWAYS .deviceCredential (["pop", "pin"]).
    let fallbackResult = try await PaymentDeviceAuthPolicy.authenticate(
        biometricsReady: true,
        deviceCredentialReady: true,
        evaluateBiometrics: { .fallbackToPasscode },
        evaluateDeviceCredential: { .succeeded(FakeAuthContext("fresh-passcode-ctx")) }
    )
    #expect(fallbackResult.authKind == .deviceCredential)
    #expect(fallbackResult.authKind.amr == ["pop", "pin"])
    #expect(fallbackResult.context.label == "fresh-passcode-ctx")

    // 3. Biometric cancellation propagates CancellationError cleanly without attempting passcode fallback.
    fallbackCalled = false
    await #expect(throws: CancellationError.self) {
        _ = try await PaymentDeviceAuthPolicy.authenticate(
            biometricsReady: true,
            deviceCredentialReady: true,
            evaluateBiometrics: { .cancelled },
            evaluateDeviceCredential: {
                fallbackCalled = true
                return .succeeded(FakeAuthContext("unexpected"))
            }
        )
    }
    #expect(!fallbackCalled)

    // 4. Biometric non-fallback failure throws reauthentication without attempting passcode fallback.
    fallbackCalled = false
    await #expect(throws: WalletIssue.reauthentication) {
        _ = try await PaymentDeviceAuthPolicy.authenticate(
            biometricsReady: true,
            deviceCredentialReady: true,
            evaluateBiometrics: { .failed },
            evaluateDeviceCredential: {
                fallbackCalled = true
                return .succeeded(FakeAuthContext("unexpected"))
            }
        )
    }
    #expect(!fallbackCalled)

    // 5. Biometrics unavailable, passcode available -> .deviceCredential (["pop", "pin"]) without evaluating biometrics.
    var biometricsCalled = false
    let passcodeOnlyResult = try await PaymentDeviceAuthPolicy.authenticate(
        biometricsReady: false,
        deviceCredentialReady: true,
        evaluateBiometrics: {
            biometricsCalled = true
            return .succeeded(FakeAuthContext("unexpected"))
        },
        evaluateDeviceCredential: { .succeeded(FakeAuthContext("passcode-only-ctx")) }
    )
    #expect(passcodeOnlyResult.authKind == .deviceCredential)
    #expect(passcodeOnlyResult.authKind.amr == ["pop", "pin"])
    #expect(passcodeOnlyResult.context.label == "passcode-only-ctx")
    #expect(!biometricsCalled)

    // 6. Passcode fallback cancelled -> propagates CancellationError.
    await #expect(throws: CancellationError.self) {
        _ = try await PaymentDeviceAuthPolicy.authenticate(
            biometricsReady: true,
            deviceCredentialReady: true,
            evaluateBiometrics: { PaymentAuthEvaluationResult<FakeAuthContext>.fallbackToPasscode },
            evaluateDeviceCredential: { .cancelled }
        )
    }

    // 7. Neither biometric nor device credential ready -> reauthentication.
    await #expect(throws: WalletIssue.reauthentication) {
        _ = try await PaymentDeviceAuthPolicy.authenticate(
            biometricsReady: false,
            deviceCredentialReady: false,
            evaluateBiometrics: { .succeeded(FakeAuthContext("unused")) },
            evaluateDeviceCredential: { .succeeded(FakeAuthContext("unused")) }
        )
    }
}

@Test func localDisclosureCacheAcceptsCyrillicUTF8AndRejectsControlCharsOrNFD() throws {
    let key = try WalletECDSA.generate()
    let digest = try WalletEncoding.sha256Hex(Data("policy".utf8))
    let receipt = PIDPairActivationReceipt(
        issuanceTransactionID: "tx-cyrillic-1",
        runID: "run-1",
        mdocCredentialDigest: digest,
        sdJWTCredentialDigest: digest,
        mdocTargetKeyJKT: "jkt-1",
        sdJWTTargetKeyJKT: "jkt-2",
        pairBindingDigest: digest,
        receiptDigest: digest,
        activatedAt: 1_000,
        expiresAt: 2_000,
        gateLiftCount: 1
    )

    let valid = try LocalDisclosureCache.issue(
        activationReceipt: receipt,
        signedPolicyDigest: digest,
        attributes: [
            "family_name": .text("Петров"),
            "given_name": .text("Иван Георгиев"),
            "resident_address": .text("гр. София, бул. Витоша 1"),
            "personal_administrative_number": .text("9099990001"),
        ],
        signingKey: key
    )
    #expect(valid.attributes["family_name"] == .text("Петров"))
    #expect(valid.attributes["resident_address"] == .text("гр. София, бул. Витоша 1"))

    // Control characters (newline, NUL, C1) and NFD decomposed Cyrillic must be rejected.
    for invalidValue in ["Петров\n", "Петров\0", "Петров\u{0085}", "И\u{0306}ван", "   "] {
        #expect(throws: WalletContractError.self) {
            _ = try LocalDisclosureCache.issue(
                activationReceipt: receipt,
                signedPolicyDigest: digest,
                attributes: ["family_name": .text(invalidValue)],
                signingKey: key
            )
        }
    }

    // Protocol identifiers (attribute names) must remain visible ASCII only.
    #expect(throws: WalletContractError.self) {
        _ = try LocalDisclosureCache.issue(
            activationReceipt: receipt,
            signedPolicyDigest: digest,
            attributes: ["фамилия": .text("Петров")],
            signingKey: key
        )
    }
}
