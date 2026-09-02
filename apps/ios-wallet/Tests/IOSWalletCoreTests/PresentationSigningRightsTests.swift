import Foundation
import XCTest
@testable import IOSWalletCore

private let canonAgeAttribute = "age_over_18"
private let canonAgeDocumentType = "eu.europa.ec.av.1"
private let canonRequestURITTLSeconds: Int64 = 300
private let canonMinimumReleaseMillis: Int64 = 5_000
private let canonMaximumReleaseMillis: Int64 = 5_100
private let canonMaximumRoundTripMillis: Int64 = 30_000
private let canonPadesProfile = "PAdES Baseline B-B"
private let canonPadesAlgorithm = "ECDSA P-256/SHA-256"
private let canonSigningChallengeBits = 256
private let canonSigningChallengeSeconds: Int64 = 300
private let canonMaximumLeafValidityDays = 30
private let canonChallengeProofType = "application/vnd.bg-open-wallet.device-certificate-challenge-proof.v1+jws"
private let canonChallengeProofDomain = "BGOW_DEVICE_CERTIFICATE_CHALLENGE_V1"
private let canonTransportStates: Set<String> = [
    "QUEUED", "HANDED_OFF", "RECEIVED", "FAILED_RETRYABLE", "FAILED_FINAL", "EXPIRED", "DELETED",
]
private let canonRightsDispositions: Set<String> = [
    "hand-off", "accepted", "partial", "retained", "processor-pending", "completed",
]
private let claimedSigningTime = Date(timeIntervalSince1970: 1_777_628_791) // 2026-05-01T09:46:31Z

final class PresentationSigningRightsTests: XCTestCase {
    func testAC1SignedLocalCacheFreshMinimalByteStableTerminalAndNoEgressSurface() throws {
        XCTAssertEqual(OnlinePresentationClient.requestURITTLSeconds, canonRequestURITTLSeconds)
        XCTAssertEqual(DisclosureMinimizer.ageAttribute, canonAgeAttribute)
        XCTAssertEqual(DisclosureMinimizer.ageDocumentType, canonAgeDocumentType)
        XCTAssertEqual(Set(DisclosureValueKind.allCases.map(String.init(describing:))), ["text", "boolean"])
        XCTAssertEqual(
            Set(OnlinePresentationState.allCases.map(String.init(describing:))),
            ["requestFetched", "authorized", "responded", "terminated"]
        )

        let openID4VP = try OpenID4VPFixture()
        let jar = try openID4VP.jar()
        let duplicate = OnlinePresentationClient()
        XCTAssertEqual(try duplicate.fetch(requestURI: openID4VP.requestURI, invocationClientID: openID4VP.clientID, jarBytes: jar, trust: openID4VP.trust(), trustedNow: openID4VP.now).body, jar)
        XCTAssertEqual(try duplicate.fetch(requestURI: openID4VP.requestURI, invocationClientID: openID4VP.clientID, jarBytes: Data(jar), trust: openID4VP.trust(), trustedNow: openID4VP.now + 1).body, jar)
        var changed = jar
        changed[changed.index(before: changed.endIndex)] ^= 1
        XCTAssertEqual(try duplicate.fetch(requestURI: openID4VP.requestURI, invocationClientID: openID4VP.clientID, jarBytes: changed, trust: openID4VP.trust(), trustedNow: openID4VP.now + 1).status, .gone)
        XCTAssertEqual(try duplicate.fetch(requestURI: openID4VP.requestURI, invocationClientID: openID4VP.clientID, jarBytes: jar, trust: openID4VP.trust(), trustedNow: openID4VP.now + 1).status, .gone)

        let expired = OnlinePresentationClient()
        XCTAssertEqual(try expired.fetch(requestURI: openID4VP.requestURI, invocationClientID: openID4VP.clientID, jarBytes: jar, trust: openID4VP.trust(), trustedNow: openID4VP.now).status, .ok)
        XCTAssertEqual(try expired.fetch(requestURI: openID4VP.requestURI, invocationClientID: openID4VP.clientID, jarBytes: jar, trust: openID4VP.trust(), trustedNow: openID4VP.now + 299).status, .gone)

        let cache = try disclosureCache([
            "family_name": .text("Synthetic"), "given_name": .text("Person"),
            "personal_administrative_number": .text("0000000000"),
        ])
        var corruptCacheSignature = cache.detachedSignature
        corruptCacheSignature[corruptCacheSignature.index(before: corruptCacheSignature.endIndex)] ^= 1
        XCTAssertThrowsError(try LocalDisclosureCache(
            activationReceipt: cache.activationReceipt,
            signedPolicyDigest: cache.signedPolicyDigest,
            attributes: cache.attributes,
            signerPublicKey: cache.signerPublicKey,
            detachedSignature: corruptCacheSignature
        ))

        let online = OnlinePresentationClient()
        _ = try online.fetch(requestURI: openID4VP.requestURI, invocationClientID: openID4VP.clientID, jarBytes: jar, trust: openID4VP.trust(), trustedNow: openID4VP.now)
        let onlineClaims: Set<String> = ["family_name", "given_name", "personal_administrative_number"]
        let authorization = try disclosureAuthorization(
            policyDigest: cache.signedPolicyDigest, attributes: onlineClaims, issuedAt: 1_001
        )
        let disclosure = try online.authorize(
            cache: cache, requestedAttributes: onlineClaims, allowlistedAttributes: onlineClaims,
            authorization: authorization, trustedNow: 1_002
        )
        XCTAssertEqual(Set(disclosure.attributes.keys), onlineClaims)
        try online.acceptResponse(presentationDigest: digest("accepted-online-response"))
        XCTAssertEqual(try online.fetch(requestURI: openID4VP.requestURI, invocationClientID: openID4VP.clientID, jarBytes: jar, trust: openID4VP.trust(), trustedNow: openID4VP.now + 1).status, .gone)

        XCTAssertThrowsError(try DisclosureAuthorization(
            authorizationID: b64(seed: 1, count: 16), policyDigest: cache.signedPolicyDigest,
            chosenAttributes: ["family_name"], issuedAt: 1_000, expiresAt: 1_100, userSelected: false
        ))
        XCTAssertThrowsError(try DisclosureMinimizer.authorize(
            cache: cache, requestedAttributes: ["family_name"], allowlistedAttributes: ["family_name"],
            authorization: disclosureAuthorization(
                policyDigest: digest("forged-policy"), attributes: ["family_name"], issuedAt: 1_001
            ), trustedNow: 1_002
        ))
        XCTAssertThrowsError(try DisclosureMinimizer.authorize(
            cache: cache, requestedAttributes: ["birth_date"], allowlistedAttributes: [canonAgeAttribute],
            authorization: disclosureAuthorization(
                policyDigest: cache.signedPolicyDigest, attributes: ["birth_date"], issuedAt: 1_001
            ), trustedNow: 1_002
        ))
        XCTAssertThrowsError(try DisclosureMinimizer.authorize(
            cache: cache, requestedAttributes: ["family_name"], allowlistedAttributes: ["family_name"],
            authorization: disclosureAuthorization(
                policyDigest: cache.signedPolicyDigest, attributes: ["family_name"], issuedAt: 900
            ), trustedNow: 1_201
        ))
        XCTAssertThrowsError(try DisclosureMinimizer.authorize(
            cache: cache, requestedAttributes: ["family_name"], allowlistedAttributes: ["family_name"],
            authorization: authorization, trustedNow: 1_002
        ))

        let sources = try ["Presentation.swift", "ReaderAuth.swift"].map { try coreSource($0) }.joined()
        for forbidden in ["URLSession", "NWConnection", "connect(", "upload", "telemetry", "analytics"] {
            XCTAssertFalse(sources.localizedCaseInsensitiveContains(forbidden), "presentation egress surface exists: \(forbidden)")
        }
        for hiddenRoute in ["startNFC", "startWiFiAware", "startL2CAP", "startReverseRetrieval"] {
            XCTAssertFalse(sources.contains(hiddenRoute), "disabled proximity route exists: \(hiddenRoute)")
        }
    }

    func testAC2FourRealKeysReaderAuthDeviceSignatureBooleanAgeOneUseAndStatus20() throws {
        XCTAssertEqual(Set(HolderReaderAlgorithm.allCases.map(String.init(describing:))), ["es256"])
        XCTAssertEqual(Set(HolderReaderKeyPurpose.allCases.map(String.init(describing:))), ["readerAuthOnly"])
        XCTAssertEqual(ProximityPresentationClient.minimumReleaseMillis, canonMinimumReleaseMillis)
        XCTAssertEqual(ProximityPresentationClient.maximumReleaseMillis, canonMaximumReleaseMillis)
        XCTAssertEqual(ProximityPresentationClient.maximumRoundTripMillis, canonMaximumRoundTripMillis)

        let reader = try WalletECDSA.generate()
        let readerChain = try X509SyntheticIssuer.issue(
            publicKey: reader.publicKey, options: SyntheticLeafOptions(purpose: .readerAuth), now: claimedSigningTime
        )
        let transcript = Data("ISO_READER_AUTHENTICATION_BYTES_SESSION_TRANSCRIPT_AND_ITEMS_REQUEST".utf8)
        let readerAuthCOSE = try CoseSign1.signDetached(transcript, key: reader)
        let readerBinding = HolderReaderBinding(
            rpID: "rp-syn-age-check", serviceInstanceID: "rp-syn-age-check-v1",
            certificateReference: "reader-leaf-v1", keyPurpose: .readerAuthOnly
        )
        XCTAssertNoThrow(try HolderReaderAuthVerifier.verify(
            binding: readerBinding, readerAuthenticationBytes: transcript,
            detachedCoseSign1: readerAuthCOSE, readerChain: readerChain,
            acceptedRPAccessRoot: readerChain.root, now: claimedSigningTime
        ))
        XCTAssertThrowsError(try HolderReaderAuthVerifier.verify(
            binding: readerBinding, readerAuthenticationBytes: Data(),
            detachedCoseSign1: readerAuthCOSE, readerChain: readerChain,
            acceptedRPAccessRoot: readerChain.root, now: claimedSigningTime
        ))
        XCTAssertThrowsError(try HolderReaderAuthVerifier.verify(
            binding: readerBinding, readerAuthenticationBytes: transcript,
            detachedCoseSign1: Data(), readerChain: readerChain,
            acceptedRPAccessRoot: readerChain.root, now: claimedSigningTime
        ))
        var corruptReaderAuth = readerAuthCOSE
        corruptReaderAuth[corruptReaderAuth.index(before: corruptReaderAuth.endIndex)] ^= 1
        XCTAssertThrowsError(try HolderReaderAuthVerifier.verify(
            binding: readerBinding, readerAuthenticationBytes: transcript,
            detachedCoseSign1: corruptReaderAuth, readerChain: readerChain,
            acceptedRPAccessRoot: readerChain.root, now: claimedSigningTime
        ))
        let longReaderChain = try X509SyntheticIssuer.issue(
            publicKey: reader.publicKey,
            options: SyntheticLeafOptions(purpose: .readerAuth, validityDays: 31), now: claimedSigningTime
        )
        XCTAssertThrowsError(try HolderReaderAuthVerifier.verify(
            binding: readerBinding, readerAuthenticationBytes: transcript,
            detachedCoseSign1: readerAuthCOSE, readerChain: longReaderChain,
            acceptedRPAccessRoot: longReaderChain.root, now: claimedSigningTime
        ))
        let unacceptedRoot = try X509SyntheticIssuer.issue(
            publicKey: reader.publicKey, options: SyntheticLeafOptions(purpose: .readerAuth), now: claimedSigningTime
        ).root
        XCTAssertThrowsError(try HolderReaderAuthVerifier.verify(
            binding: readerBinding, readerAuthenticationBytes: transcript,
            detachedCoseSign1: readerAuthCOSE, readerChain: readerChain,
            acceptedRPAccessRoot: unacceptedRoot, now: claimedSigningTime
        ))

        let walletSession = try WalletECDSA.generate()
        let readerSession = try WalletECDSA.generate()
        let device = try WalletECDSA.generate()
        let session = try ProximitySessionBinding(
            walletSessionPublicKey: walletSession.publicKey,
            readerSessionPublicKey: readerSession.publicKey,
            readerLeafCertificate: readerChain.leaf,
            credentialDeviceAuthPublicKey: device.publicKey
        )
        XCTAssertEqual(session.walletSessionKeyJKT, try rfc7638Oracle(walletSession.publicKey))
        XCTAssertEqual(session.readerSessionKeyJKT, try rfc7638Oracle(readerSession.publicKey))
        XCTAssertEqual(session.readerAuthKeyJKT, try rfc7638Oracle(reader.publicKey))
        XCTAssertEqual(session.credentialDeviceAuthKeyJKT, try rfc7638Oracle(device.publicKey))
        XCTAssertEqual(session.readerAuthLeafSPKISHA256, digest(readerChain.leaf.publicKey.spkiDER))
        XCTAssertThrowsError(try ProximitySessionBinding(
            walletSessionPublicKey: walletSession.publicKey,
            readerSessionPublicKey: walletSession.publicKey,
            readerLeafCertificate: readerChain.leaf,
            credentialDeviceAuthPublicKey: device.publicKey
        ))
        XCTAssertThrowsError(try ProximitySessionBinding(
            walletSessionPublicKey: reader.publicKey,
            readerSessionPublicKey: readerSession.publicKey,
            readerLeafCertificate: readerChain.leaf,
            credentialDeviceAuthPublicKey: device.publicKey
        ))

        let deviceAuthentication = Data("DeviceAuthentication(SessionTranscript,DocType,DeviceNameSpaces)".utf8)
        let request = proximityRequest(
            session: session, readerBinding: readerBinding, transcript: transcript,
            readerAuthCOSE: readerAuthCOSE, readerChain: readerChain,
            deviceAuthentication: deviceAuthentication
        )
        let pool = try poaPool()
        let response = try ProximityPresentationClient().respond(
            request: request,
            cache: disclosureCache([canonAgeAttribute: .boolean(true)]),
            authorization: disclosureAuthorization(
                policyDigest: digest("presentation-policy"), attributes: [canonAgeAttribute], issuedAt: 1_001
            ),
            pool: pool, ordinal: 0, trustedNow: 1_002, trustedDate: claimedSigningTime,
            deviceAuthenticationSigner: DeviceAuthenticationKey(key: device)
        )
        XCTAssertEqual(response.documentType, canonAgeDocumentType)
        XCTAssertEqual(response.disclosedAttributes, [canonAgeAttribute])
        XCTAssertEqual(response.deviceResponseStatus, 0)
        XCTAssertEqual(response.finalSessionStatus, 20)
        XCTAssertTrue(CoseSign1.verifyDetached(
            response.deviceSignatureCoseSign1, payload: deviceAuthentication, publicKey: device.publicKey
        ))
        var corruptDeviceSignature = response.deviceSignatureCoseSign1
        corruptDeviceSignature[corruptDeviceSignature.index(before: corruptDeviceSignature.endIndex)] ^= 1
        XCTAssertFalse(CoseSign1.verifyDetached(corruptDeviceSignature, payload: deviceAuthentication, publicKey: device.publicKey))
        XCTAssertThrowsError(try pool.reserve(ordinal: 0))

        XCTAssertThrowsError(try rejectedProximity(request.withReaderCOSE(Data()), signer: DeviceAuthenticationKey(key: device)))
        XCTAssertThrowsError(try rejectedProximity(request.withReaderChain(nil), signer: DeviceAuthenticationKey(key: device)))
        XCTAssertThrowsError(try rejectedProximity(request, signer: CorruptDeviceSigner(key: device)))
        XCTAssertThrowsError(try rejectedProximity(request.withTransport(.nfc), signer: DeviceAuthenticationKey(key: device)))
        XCTAssertThrowsError(try rejectedProximity(request.withFinalStatus(10), signer: DeviceAuthenticationKey(key: device)))
        XCTAssertThrowsError(try rejectedProximity(
            request, signer: DeviceAuthenticationKey(key: device),
            cache: disclosureCache([canonAgeAttribute: .text("true")])
        ))
    }

    func testAC3RealPAdESBBByteRangeCMSClaimedTimeCertificateAndTypedFinalize() throws {
        XCTAssertEqual(SyntheticDeviceSigningClient.padesProfile, canonPadesProfile)
        XCTAssertEqual(SyntheticDeviceSigningClient.signatureAlgorithm, canonPadesAlgorithm)
        XCTAssertEqual(SyntheticDeviceSigningClient.challengeTTLSeconds, canonSigningChallengeSeconds)
        XCTAssertEqual(SyntheticDeviceSigningClient.maximumLeafValidityDays, canonMaximumLeafValidityDays)
        XCTAssertEqual(canonSigningChallengeBits, 256)
        XCTAssertEqual(
            Set(TypedValidationResult.allCases.map(String.init(describing:))),
            ["valid", "invalid", "indeterminate", "invalidRevoked"]
        )

        let adapter = try SyntheticOpaqueKeyAdapter(profile: .synthetic)
        XCTAssertThrowsError(try signingClient(
            manifest: KeyLaneManifest(signatureVerified: false, selectedLanes: [.syntheticOpaque], profile: .synthetic),
            adapter: adapter
        ))
        XCTAssertThrowsError(try signingClient(
            manifest: KeyLaneManifest(signatureVerified: true, selectedLanes: [], profile: .synthetic),
            adapter: adapter
        ))
        XCTAssertThrowsError(try signingClient(
            manifest: KeyLaneManifest(
                signatureVerified: true, selectedLanes: [.syntheticOpaque, .physicalSecureEnclave], profile: .synthetic
            ), adapter: adapter
        ))
        XCTAssertThrowsError(try SyntheticSigningChallenge(value: b64(seed: 1, count: 31), issuedAt: 1_000, expiresAt: 1_300))
        XCTAssertThrowsError(try SyntheticSigningChallenge(value: b64(seed: 1, count: 32), issuedAt: 1_000, expiresAt: 1_301))

        let client = try signingClient(
            manifest: KeyLaneManifest(signatureVerified: true, selectedLanes: [.syntheticOpaque], profile: .synthetic),
            adapter: adapter
        )
        let csr = Data("synthetic-pkcs10-csr-der".utf8)
        let requestID = b64(seed: 20, count: 16)
        let runID = b64(seed: 21, count: 16)
        let challenge = try SyntheticSigningChallenge(value: b64(seed: 22, count: 32), issuedAt: 1_000, expiresAt: 1_300)
        let stage = try client.stage(
            keyID: "document-signing-key", csrDER: csr, requestID: requestID, runID: runID,
            challenge: challenge, trustedNow: 1_001
        )
        let proof = try XCTUnwrap(String(data: client.challengeProof(), encoding: .ascii)).split(separator: ".").map(String.init)
        XCTAssertEqual(proof.count, 3)
        let expectedHeader = "{\"alg\":\"ES256\",\"kid\":\"\(WalletEncoding.base64URL(try WalletCrypto.sha256(client.publicKeySPKI())))\",\"typ\":\"\(canonChallengeProofType)\"}"
        let expectedPayload = "{\"certificate_challenge\":\"\(challenge.value)\",\"csr_sha256\":\"\(digest(csr))\",\"domain\":\"\(canonChallengeProofDomain)\",\"profile_id\":\"synthetic-device-signing-v1\",\"request_id\":\"\(requestID)\",\"run_id\":\"\(runID)\"}"
        XCTAssertEqual(try WalletEncoding.decodeBase64URL(proof[0], field: "proof header"), Data(expectedHeader.utf8))
        XCTAssertEqual(try WalletEncoding.decodeBase64URL(proof[1], field: "proof payload"), Data(expectedPayload.utf8))
        let proofSignature = try WalletEncoding.decodeBase64URL(proof[2], field: "proof signature")
        XCTAssertEqual(proofSignature.count, 64)
        XCTAssertTrue(WalletECDSA.verifyRaw(
            proofSignature, data: Data((proof[0] + "." + proof[1]).utf8),
            publicKey: try WalletECDSA.publicKey(fromSPKI: client.publicKeySPKI())
        ))

        func chain(_ options: SyntheticLeafOptions = SyntheticLeafOptions(purpose: .documentSigning)) throws -> SyntheticCertificateChain {
            try X509SyntheticIssuer.issue(
                publicKey: WalletECDSA.publicKey(fromSPKI: client.publicKeySPKI()),
                options: options, now: claimedSigningTime
            )
        }
        XCTAssertThrowsError(try client.acceptCertificate(X509SyntheticIssuer.issue(
            publicKey: WalletECDSA.generate().publicKey,
            options: SyntheticLeafOptions(purpose: .documentSigning), now: claimedSigningTime
        )))
        XCTAssertThrowsError(try client.acceptCertificate(chain(SyntheticLeafOptions(
            purpose: .documentSigning, identityFreeSubject: false
        ))))
        XCTAssertThrowsError(try client.acceptCertificate(chain(SyntheticLeafOptions(
            purpose: .documentSigning, serialOctets: 15
        ))))
        XCTAssertThrowsError(try client.acceptCertificate(chain(SyntheticLeafOptions(
            purpose: .documentSigning, digitalSignatureOnly: false
        ))))
        XCTAssertThrowsError(try client.acceptCertificate(chain(SyntheticLeafOptions(
            purpose: .documentSigning, includeQCStatements: true
        ))))
        XCTAssertThrowsError(try client.acceptCertificate(chain(SyntheticLeafOptions(
            purpose: .documentSigning, validityDays: 31
        ))))
        let signingChain = try chain()
        try client.acceptCertificate(signingChain)

        let domainSource = try coreSource("Domain.swift")
        let protocolBlock = try XCTUnwrap(
            domainSource.components(separatedBy: "public protocol SecureKeyAdapter").last?.components(separatedBy: "}\n\n").first
        )
        XCTAssertFalse(protocolBlock.localizedCaseInsensitiveContains("export"))
        XCTAssertFalse(protocolBlock.localizedCaseInsensitiveContains("privateKey"))

        let authorization = try adapter.freshAuthorization(for: stage.handle, operation: "SIGN", sequence: 2)
        let signed = try client.signPDF(handle: stage.handle, freshAuthorization: authorization, pdfBytes: minimalPDF())
        let parsed = try inspectPades(signed, expectedDate: "20260501094631", leafDER: signingChain.leafDER)
        XCTAssertEqual(parsed.signedAttributeOIDs, [
            "1.2.840.113549.1.9.3", "1.2.840.113549.1.9.4", "1.2.840.113549.1.9.16.2.47",
        ])
        XCTAssertTrue(parsed.signatureVerified)
        XCTAssertThrowsError(try inspectPades(omitPadesClaimedTime(signed), expectedDate: "20260501094631", leafDER: signingChain.leafDER))
        XCTAssertThrowsError(try inspectPades(alterPadesClaimedTime(signed), expectedDate: "20260501094631", leafDER: signingChain.leafDER))
        XCTAssertThrowsError(try inspectPades(corruptPadesSignature(signed), expectedDate: "20260501094631", leafDER: signingChain.leafDER))
        XCTAssertThrowsError(try inspectPades(corruptPadesByteRange(signed), expectedDate: "20260501094631", leafDER: signingChain.leafDER))
        XCTAssertThrowsError(try inspectPades(corruptPadesMessageDigest(signed), expectedDate: "20260501094631", leafDER: signingChain.leafDER))
        let artifact = String(data: signed, encoding: .isoLatin1)!.lowercased()
        for forbidden in ["timestamp", "/dss", "qes", "qcstatements", "qcp-n", "legal-effect"] {
            XCTAssertFalse(artifact.contains(forbidden), "forbidden signing claim/structure exists: \(forbidden)")
        }
        XCTAssertThrowsError(try adapter.sign(Data("reuse".utf8), with: stage.handle, authorization: authorization))
        for result in [TypedValidationResult.invalid, .indeterminate, .invalidRevoked] {
            XCTAssertThrowsError(try client.finalize(result))
        }
        XCTAssertEqual(try client.finalize(.valid).validation, .valid)
    }

    func testAC4CanonReadPurposeBoundHandoffStatesRightsDispositionsAndNoInventedSurface() throws {
        XCTAssertEqual(try readTransportStatesFromCanon(), canonTransportStates)
        XCTAssertEqual(Set(HandoffTransportState.allCases.map(\.rawValue)), canonTransportStates)
        XCTAssertEqual(try readRightsDispositionsFromCanon(), canonRightsDispositions)
        XCTAssertEqual(Set(RightsRequestDisposition.allCases.map(\.rawValue)), canonRightsDispositions)
        XCTAssertNotEqual(HandoffTransportState.handedOff, .received)
        XCTAssertEqual(
            Set(HandoffChannel.allCases.map(String.init(describing:))),
            ["selfCare", "support", "controllerRights"]
        )
        XCTAssertEqual(
            Set(HandoffPurpose.allCases.map(String.init(describing:))),
            ["lostUnitRecovery", "technicalSupport", "controllerRightsAction"]
        )

        let policy = PurposeBoundHandoffPolicy()
        let selfCare = handoffRequest(.selfCare, seed: 1)
        let support = handoffRequest(.support, seed: 2)
        let rights = handoffRequest(.controllerRights, seed: 3)
        let selfCareQueued = try policy.admit(selfCare)
        let supportQueued = try policy.admit(support)
        let rightsQueued = try policy.admit(rights)
        XCTAssertEqual(selfCareQueued.transportState, .queued)
        XCTAssertEqual(supportQueued.transportState, .queued)
        XCTAssertEqual(rightsQueued.transportState, .queued)
        let selfCareHandedOff = try policy.advanceTransport(selfCareQueued, to: .handedOff)
        XCTAssertEqual(try policy.advanceTransport(selfCareHandedOff, to: .received).transportState, .received)
        XCTAssertEqual(try policy.advanceTransport(supportQueued, to: .failedRetryable).transportState, .failedRetryable)
        let rightsHandedOff = try policy.advanceTransport(rightsQueued, to: .handedOff)
        let accepted = try policy.advanceRights(policy.beginRights(rightsHandedOff), to: .accepted)
        let pending = try policy.advanceRights(accepted, to: .processorPending)
        XCTAssertEqual(try policy.advanceRights(pending, to: .completed).disposition, .completed)
        XCTAssertThrowsError(try policy.advanceTransport(selfCareHandedOff, to: .deleted))
        XCTAssertThrowsError(try policy.admit(selfCare))
        XCTAssertThrowsError(try policy.admit(PurposeBoundHandoffRequest(
            channel: .selfCare, purpose: .technicalSupport, authority: selfCare.authority,
            oneTimeReference: b64(seed: 4, count: 16), selectedScope: selfCare.selectedScope
        )))
        XCTAssertThrowsError(try policy.admit(PurposeBoundHandoffRequest(
            channel: .selfCare, purpose: .lostUnitRecovery, authority: "support.bg-open-wallet.test",
            oneTimeReference: b64(seed: 5, count: 16), selectedScope: selfCare.selectedScope
        )))
        XCTAssertThrowsError(try policy.admit(PurposeBoundHandoffRequest(
            channel: .selfCare, purpose: .lostUnitRecovery, authority: selfCare.authority,
            oneTimeReference: b64(seed: 6, count: 16), selectedScope: ["unit_reference", "history"]
        )))

        for child in Mirror(reflecting: selfCareQueued).children {
            XCTAssertFalse(child.value is Data, "handoff receipt carries returned bytes")
            XCTAssertFalse((child.label ?? "").lowercased().contains("returneddata"))
            XCTAssertFalse((child.label ?? "").lowercased().contains("payload"))
        }
        let source = try coreSource("RightsHandoff.swift")
        for forbidden in ["CentralHistory", "ReturnedDataCache", "KeyRestore", "Migration", "SimultaneousUnit"] {
            XCTAssertFalse(source.contains(forbidden), "forbidden rights surface exists: \(forbidden)")
        }
    }

    func testBGOW00133ObligationToRegressionMappingIsExact() throws {
        let mapping: [String: [String]] = [
            "AC1": ["testAC1SignedLocalCacheFreshMinimalByteStableTerminalAndNoEgressSurface"],
            "AC2": ["testAC2FourRealKeysReaderAuthDeviceSignatureBooleanAgeOneUseAndStatus20"],
            "AC3": ["testAC3RealPAdESBBByteRangeCMSClaimedTimeCertificateAndTypedFinalize"],
            "AC4": ["testAC4CanonReadPurposeBoundHandoffStatesRightsDispositionsAndNoInventedSurface"],
        ]
        XCTAssertEqual(Set(mapping.keys), ["AC1", "AC2", "AC3", "AC4"])
        let source = try String(contentsOf: URL(fileURLWithPath: #filePath), encoding: .utf8)
        for testName in mapping.values.flatMap({ $0 }) {
            XCTAssertEqual(source.components(separatedBy: "func \(testName)() throws").count - 1, 1)
        }
        XCTAssertTrue(source.contains("XCTAssertThrowsError"), "mapped regressions discarded their rejection oracle")
        XCTAssertTrue(try coreSource("Presentation.swift").contains("resetBytes"), "mapped AC1 regression discarded its zeroization oracle")
        XCTAssertTrue(source.contains("signatureVerified"), "mapped AC3 regression discarded real-signature verification")
    }
}

private final class CorruptDeviceSigner: DeviceAuthenticationSigning {
    let key: WalletECDSAKey
    var publicKey: WalletECPublicKey { key.publicKey }
    init(key: WalletECDSAKey) { self.key = key }
    func sign(_ deviceAuthenticationBytes: Data) throws -> Data {
        var signature = try CoseSign1.signDetached(deviceAuthenticationBytes, key: key)
        signature[signature.index(before: signature.endIndex)] ^= 1
        return signature
    }
}

private extension ProximityPresentationRequest {
    func replacing(
        readerCOSE: Data? = nil, replaceReaderCOSE: Bool = false,
        readerChain: SyntheticCertificateChain?? = nil,
        transport: ProximityTransport? = nil, finalStatus: Int? = nil
    ) -> ProximityPresentationRequest {
        ProximityPresentationRequest(
            sessionBinding: sessionBinding, readerBinding: readerBinding,
            readerAuthenticationBytes: readerAuthenticationBytes,
            detachedReaderAuthCoseSign1: replaceReaderCOSE ? readerCOSE! : detachedReaderAuthCoseSign1,
            readerCertificateChain: readerChain ?? readerCertificateChain,
            acceptedRPAccessRoot: acceptedRPAccessRoot,
            deviceAuthenticationBytes: deviceAuthenticationBytes,
            transport: transport ?? self.transport, documentType: documentType, namespace: namespace,
            requestedAttributes: requestedAttributes, intentToRetain: intentToRetain,
            roundTrips: roundTrips, roundTripMillis: roundTripMillis, releaseMillis: releaseMillis,
            requestedDeviceResponseStatus: requestedDeviceResponseStatus,
            requestedFinalSessionStatus: finalStatus ?? requestedFinalSessionStatus
        )
    }
    func withReaderCOSE(_ value: Data) -> ProximityPresentationRequest {
        replacing(readerCOSE: value, replaceReaderCOSE: true)
    }
    func withReaderChain(_ value: SyntheticCertificateChain?) -> ProximityPresentationRequest {
        replacing(readerChain: .some(value))
    }
    func withTransport(_ value: ProximityTransport) -> ProximityPresentationRequest { replacing(transport: value) }
    func withFinalStatus(_ value: Int) -> ProximityPresentationRequest { replacing(finalStatus: value) }
}

private func disclosureCache(_ attributes: [String: DisclosureValue]) throws -> LocalDisclosureCache {
    try LocalDisclosureCache.issue(
        activationReceipt: PIDPairActivationReceipt(
            issuanceTransactionID: b64(seed: 10, count: 16), runID: b64(seed: 11, count: 16),
            mdocCredentialDigest: digest("mdoc"), sdJWTCredentialDigest: digest("sd-jwt"),
            mdocTargetKeyJKT: b64(seed: 12, count: 32), sdJWTTargetKeyJKT: b64(seed: 13, count: 32),
            pairBindingDigest: digest("pair"), receiptDigest: digest("receipt"),
            activatedAt: 1_000, expiresAt: 2_000, gateLiftCount: 1
        ),
        signedPolicyDigest: digest("presentation-policy"), attributes: attributes,
        signingKey: WalletECDSA.generate()
    )
}

private func disclosureAuthorization(
    policyDigest: String, attributes: Set<String>, issuedAt: Int64
) throws -> DisclosureAuthorization {
    try DisclosureAuthorization(
        authorizationID: b64(seed: Int(issuedAt % 200), count: 16), policyDigest: policyDigest,
        chosenAttributes: attributes, issuedAt: issuedAt, expiresAt: issuedAt + 100, userSelected: true
    )
}

private func poaPool() throws -> ProofOfAgeGenerationStore {
    try ProofOfAgeGenerationStore(initial: ProofOfAgeGeneration(
        generationID: 1,
        statusReferences: (0..<30).map { "status-\($0)" },
        entries: Dictionary(uniqueKeysWithValues: (0..<30).map { ($0, .available) })
    ))
}

private func proximityRequest(
    session: ProximitySessionBinding, readerBinding: HolderReaderBinding,
    transcript: Data, readerAuthCOSE: Data, readerChain: SyntheticCertificateChain,
    deviceAuthentication: Data
) -> ProximityPresentationRequest {
    ProximityPresentationRequest(
        sessionBinding: session, readerBinding: readerBinding,
        readerAuthenticationBytes: transcript, detachedReaderAuthCoseSign1: readerAuthCOSE,
        readerCertificateChain: readerChain, acceptedRPAccessRoot: readerChain.root,
        deviceAuthenticationBytes: deviceAuthentication,
        transport: .qrBLEGATT, documentType: canonAgeDocumentType, namespace: canonAgeDocumentType,
        requestedAttributes: [canonAgeAttribute], intentToRetain: false, roundTrips: 1,
        roundTripMillis: canonMaximumRoundTripMillis, releaseMillis: canonMinimumReleaseMillis,
        requestedDeviceResponseStatus: 0, requestedFinalSessionStatus: 20
    )
}

private func rejectedProximity(
    _ request: ProximityPresentationRequest,
    signer: DeviceAuthenticationSigning,
    cache: LocalDisclosureCache? = nil
) throws {
    let actualCache = try cache ?? disclosureCache([canonAgeAttribute: .boolean(true)])
    _ = try ProximityPresentationClient().respond(
        request: request, cache: actualCache,
        authorization: disclosureAuthorization(
            policyDigest: actualCache.signedPolicyDigest, attributes: [canonAgeAttribute], issuedAt: 1_001
        ),
        pool: poaPool(), ordinal: 0, trustedNow: 1_002,
        trustedDate: claimedSigningTime, deviceAuthenticationSigner: signer
    )
}

private func rfc7638Oracle(_ key: WalletECPublicKey) throws -> String {
    let exact = "{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"\(WalletEncoding.base64URL(key.x))\",\"y\":\"\(WalletEncoding.base64URL(key.y))\"}"
    return WalletEncoding.base64URL(try WalletCrypto.sha256(Data(exact.utf8)))
}

private func signingClient(
    manifest: KeyLaneManifest, adapter: SecureKeyAdapter
) throws -> SyntheticDeviceSigningClient {
    try SyntheticDeviceSigningClient(manifest: manifest, synthetic: adapter, physical: nil, now: { claimedSigningTime })
}

private func minimalPDF() -> Data {
    let header = "%PDF-1.7\n%synthetic\n"
    let object1 = "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n"
    let object2 = "2 0 obj\n<< /Type /Pages /Count 0 /Kids [] >>\nendobj\n"
    let offset1 = header.utf8.count
    let offset2 = (header + object1).utf8.count
    let xrefOffset = (header + object1 + object2).utf8.count
    return Data((
        header + object1 + object2 + "xref\n0 3\n0000000000 65535 f \n" +
            String(format: "%010d", offset1) + " 00000 n \n" +
            String(format: "%010d", offset2) + " 00000 n \n" +
            "trailer\n<< /Size 3 /Root 1 0 R >>\nstartxref\n\(xrefOffset)\n%%EOF\n"
    ).utf8)
}

private struct PadesInspection {
    let signedAttributeOIDs: Set<String>
    let signatureVerified: Bool
}

private func inspectPades(_ pdf: Data, expectedDate: String, leafDER: Data) throws -> PadesInspection {
    guard let text = String(data: pdf, encoding: .isoLatin1) else {
        throw TestFailure.message("PDF is not ISO-8859-1")
    }
    XCTAssertTrue(text.contains("/Type /Sig"))
    XCTAssertTrue(text.contains("/Filter /Adobe.PPKLite"))
    XCTAssertTrue(text.contains("/SubFilter /ETSI.CAdES.detached"))
    let rangeValues = try captures(#"/ByteRange \[([0-9]+) ([0-9]+) ([0-9]+) ([0-9]+)\]"#, text).map {
        try XCTUnwrap(Int($0))
    }
    try requireTest(rangeValues.count == 4, "PDF ByteRange is absent")
    let range = rangeValues
    try requireTest(range[0] == 0 && range[1] > 0 && range[2] > range[1] && range[2] + range[3] == pdf.count, "PDF ByteRange is invalid")
    let claimed = try captures(#"/M \(D:([0-9]{14})Z\)"#, text)
    try requireTest(claimed == [expectedDate], "PDF claimed signing time /M is absent or altered")
    let mRange = try matchRange(#"/M \(D:[0-9]{14}Z\)"#, text)
    try requireTest(mRange.upperBound <= range[1] || mRange.lowerBound >= range[2], "PDF /M is outside signed ByteRange")
    let contentsMarker = "/Contents <"
    guard let contentsMarkerRange = text.range(of: contentsMarker) else {
        throw TestFailure.message("PDF Contents is absent")
    }
    let contentsStart = contentsMarkerRange.upperBound.utf16Offset(in: text)
    guard let contentsEndIndex = text[text.index(text.startIndex, offsetBy: contentsStart)...].firstIndex(of: ">") else {
        throw TestFailure.message("PDF Contents is unterminated")
    }
    let contentsEnd = contentsEndIndex.utf16Offset(in: text)
    try requireTest(contentsStart == range[1] && contentsEnd == range[2], "PDF Contents does not match ByteRange gap")
    let byteRange = pdf[..<range[1]] + pdf[range[2]...]
    let hex = String(text[text.index(text.startIndex, offsetBy: contentsStart)..<text.index(text.startIndex, offsetBy: contentsEnd)])
    let paddedCMS = try WalletEncoding.decodeHex(hex, field: "PDF CMS")
    let cmsLength = try TestDERReader.encodedLength(paddedCMS)
    try requireTest(paddedCMS[cmsLength...].allSatisfy { $0 == 0 }, "PDF Contents padding is not zero")
    var cmsReader = TestDERReader(Data(paddedCMS[..<cmsLength]))
    let contentInfo = try cmsReader.readSingle(tag: 0x30)
    let contentInfoFields = try contentInfo.children()
    try requireTest(try contentInfoFields[0].oid() == "1.2.840.113549.1.7.2", "CMS is not SignedData")
    let signedData = try contentInfoFields[1].children().only()
    let signedDataFields = try signedData.children()
    try requireTest(try signedDataFields[0].integer() == 1, "CMS SignedData version is wrong")
    try requireTest(try signedDataFields[1].children().only().children().only().oid() == "2.16.840.1.101.3.4.2.1", "CMS digest is not SHA-256")
    try requireTest(try signedDataFields[2].children().only().oid() == "1.2.840.113549.1.7.1", "CMS content type is not data")
    let certificates = try signedDataFields[3].children().map { $0.encoded }
    try requireTest(certificates.contains(leafDER), "CMS synthetic leaf is absent")
    let signerInfo = try signedDataFields[4].children().only()
    let signerFields = try signerInfo.children()
    try requireTest(try signerFields[2].children().only().oid() == "2.16.840.1.101.3.4.2.1", "SignerInfo digest is wrong")
    try requireTest(try signerFields[4].children().only().oid() == "1.2.840.10045.4.3.2", "SignerInfo algorithm is not ecdsa-with-SHA256")
    let attributesNode = signerFields[3]
    try requireTest(attributesNode.tag == 0xa0, "CMS signed attributes are not implicit [0]")
    let attributes: [String: [TestDERNode]] = try Dictionary(uniqueKeysWithValues: attributesNode.children().map { node in
        let fields = try node.children()
        return (try fields[0].oid(), fields)
    })
    let expectedOIDs: Set<String> = [
        "1.2.840.113549.1.9.3", "1.2.840.113549.1.9.4", "1.2.840.113549.1.9.16.2.47",
    ]
    try requireTest(Set(attributes.keys) == expectedOIDs, "CMS signed attribute set is wrong")
    try requireTest(
        try attributes["1.2.840.113549.1.9.3"]![1].children().only().oid() == "1.2.840.113549.1.7.1",
        "CMS content-type attribute is wrong"
    )
    let messageDigest = try attributes["1.2.840.113549.1.9.4"]![1].children().only().content
    try requireTest(messageDigest == WalletCrypto.sha256(Data(byteRange)), "CMS message-digest does not bind ByteRange")
    let certificateDigest = try attributes["1.2.840.113549.1.9.16.2.47"]![1].firstDescendant(tag: 0x04).content
    try requireTest(certificateDigest == WalletCrypto.sha256(leafDER), "signing-certificate-v2 does not bind leaf")
    var signedAttributesDER = attributesNode.encoded
    signedAttributesDER[signedAttributesDER.startIndex] = 0x31
    let publicKey = try extractLeafPublicKey(leafDER)
    let verified = WalletECDSA.verifyDER(signerFields[5].content, data: signedAttributesDER, publicKey: publicKey)
    try requireTest(verified, "CMS ECDSA signature does not verify")
    return PadesInspection(signedAttributeOIDs: Set(attributes.keys), signatureVerified: verified)
}

private func extractLeafPublicKey(_ certificate: Data) throws -> WalletECPublicKey {
    var certificateReader = TestDERReader(certificate)
    let root = try certificateReader.readSingle(tag: 0x30)
    let tbs = try root.children()[0].children()
    // v3 TBS: version, serial, alg, issuer, validity, subject, SPKI
    return try WalletECDSA.publicKey(fromSPKI: tbs[6].encoded)
}

private func omitPadesClaimedTime(_ pdf: Data) -> Data { mutateASCII(pdf, original: "/M (D:", replacement: "/X (D:") }
private func alterPadesClaimedTime(_ pdf: Data) -> Data {
    var result = pdf
    let marker = Data("/M (D:".utf8)
    let offset = result.range(of: marker)!.upperBound
    result[offset] = result[offset] == 0x30 ? 0x31 : 0x30
    return result
}
private func corruptPadesSignature(_ pdf: Data) -> Data { mutateCMSOctet(pdf, signature: true) }
private func corruptPadesMessageDigest(_ pdf: Data) -> Data { mutateCMSOctet(pdf, signature: false) }
private func mutateCMSOctet(_ pdf: Data, signature: Bool) -> Data {
    var result = pdf
    let text = String(data: pdf, encoding: .isoLatin1)!
    let start = text.range(of: "/Contents <")!.upperBound.utf16Offset(in: text)
    let end = text[text.index(text.startIndex, offsetBy: start)...].firstIndex(of: ">")!.utf16Offset(in: text)
    let cms = try! WalletEncoding.decodeHex(
        String(text[text.index(text.startIndex, offsetBy: start)..<text.index(text.startIndex, offsetBy: end)]), field: "CMS"
    )
    var cmsReader = TestDERReader(Data(cms[..<(try! TestDERReader.encodedLength(cms))]))
    let root = try! cmsReader.readSingle(tag: 0x30)
    let signerFields = try! root.children()[1].children().only().children()[4].children().only().children()
    let target: TestDERNode
    if signature {
        target = signerFields[5]
    } else {
        let attributes: [String: [TestDERNode]] = try! Dictionary(uniqueKeysWithValues: signerFields[3].children().map { node in
            let fields = try node.children()
            return (try fields[0].oid(), fields)
        })
        target = try! attributes["1.2.840.113549.1.9.4"]![1].children().only()
    }
    let hexOffset = start + target.contentOffset * 2
    result[hexOffset] = result[hexOffset] == 0x30 ? 0x31 : 0x30
    return result
}
private func corruptPadesByteRange(_ pdf: Data) -> Data {
    var result = pdf
    let marker = Data("/ByteRange [".utf8)
    let offset = result.range(of: marker)!.upperBound + 19
    result[offset] = result[offset] == 0x30 ? 0x31 : 0x30
    return result
}
private func mutateASCII(_ data: Data, original: String, replacement: String) -> Data {
    precondition(original.utf8.count == replacement.utf8.count)
    var result = data
    let range = result.range(of: Data(original.utf8))!
    result.replaceSubrange(range, with: Data(replacement.utf8))
    return result
}

private struct TestDERNode {
    let tag: UInt8
    let content: Data
    let encoded: Data
    let contentOffset: Int
    func children() throws -> [TestDERNode] {
        var reader = TestDERReader(content, baseOffset: contentOffset)
        return try reader.readAll()
    }
    func oid() throws -> String { try TestDERReader.decodeOID(content) }
    func integer() throws -> UInt64 { content.reduce(0) { ($0 << 8) | UInt64($1) } }
    func firstDescendant(tag expected: UInt8) throws -> TestDERNode {
        if tag == expected { return self }
        for child in try children() {
            if let found = try? child.firstDescendant(tag: expected) { return found }
        }
        throw TestFailure.message("DER descendant is absent")
    }
}

private struct TestDERReader {
    let bytes: Data
    let baseOffset: Int
    var offset = 0
    init(_ bytes: Data, baseOffset: Int = 0) { self.bytes = bytes; self.baseOffset = baseOffset }
    mutating func readSingle(tag: UInt8) throws -> TestDERNode {
        let node = try readNode()
        try requireTest(node.tag == tag && offset == bytes.count, "unexpected DER root")
        return node
    }
    mutating func readAll() throws -> [TestDERNode] {
        var nodes = [TestDERNode]()
        while offset < bytes.count { nodes.append(try readNode()) }
        return nodes
    }
    mutating func readNode() throws -> TestDERNode {
        let start = offset
        try requireTest(offset + 2 <= bytes.count, "truncated DER")
        let tag = bytes[offset]; offset += 1
        let first = Int(bytes[offset]); offset += 1
        let length: Int
        if first & 0x80 == 0 { length = first } else {
            let octets = first & 0x7f
            try requireTest((1...4).contains(octets) && offset + octets <= bytes.count, "invalid DER length")
            var value = 0
            for _ in 0..<octets { value = (value << 8) | Int(bytes[offset]); offset += 1 }
            length = value
        }
        let contentStart = offset
        try requireTest(offset + length <= bytes.count, "truncated DER content")
        offset += length
        return TestDERNode(
            tag: tag, content: Data(bytes[contentStart..<offset]), encoded: Data(bytes[start..<offset]),
            contentOffset: baseOffset + contentStart
        )
    }
    static func encodedLength(_ bytes: Data) throws -> Int {
        try requireTest(bytes.count >= 2, "truncated DER length")
        let first = Int(bytes[1])
        if first & 0x80 == 0 { return 2 + first }
        let octets = first & 0x7f
        try requireTest((1...4).contains(octets) && bytes.count >= 2 + octets, "invalid DER length")
        var content = 0
        for index in 0..<octets { content = (content << 8) | Int(bytes[2 + index]) }
        return 2 + octets + content
    }
    static func decodeOID(_ bytes: Data) throws -> String {
        try requireTest(!bytes.isEmpty, "empty OID")
        let first = Int(bytes[0])
        var arcs = [UInt64(min(first / 40, 2)), UInt64(first - min(first / 40, 2) * 40)]
        var value: UInt64 = 0
        for byte in bytes.dropFirst() {
            value = (value << 7) | UInt64(byte & 0x7f)
            if byte & 0x80 == 0 { arcs.append(value); value = 0 }
        }
        try requireTest(value == 0, "truncated OID")
        return arcs.map(String.init).joined(separator: ".")
    }
}

private enum TestFailure: Error { case message(String) }
private func requireTest(_ condition: Bool, _ message: String) throws {
    if !condition { throw TestFailure.message(message) }
}
private extension Array {
    func only() throws -> Element {
        try requireTest(count == 1, "expected one element")
        return self[0]
    }
}

private func handoffRequest(_ channel: HandoffChannel, seed: Int) -> PurposeBoundHandoffRequest {
    switch channel {
    case .selfCare:
        PurposeBoundHandoffRequest(
            channel: channel, purpose: .lostUnitRecovery, authority: "selfcare.bg-open-wallet.test",
            oneTimeReference: b64(seed: seed, count: 16), selectedScope: ["unit_reference"]
        )
    case .support:
        PurposeBoundHandoffRequest(
            channel: channel, purpose: .technicalSupport, authority: "support.bg-open-wallet.test",
            oneTimeReference: b64(seed: seed, count: 16), selectedScope: ["case_summary"]
        )
    case .controllerRights:
        PurposeBoundHandoffRequest(
            channel: channel, purpose: .controllerRightsAction, authority: "rights.bg-open-wallet.test",
            oneTimeReference: b64(seed: seed, count: 16), selectedScope: ["action", "controller_reference"]
        )
    }
}

private func readTransportStatesFromCanon() throws -> Set<String> {
    let lines = try String(contentsOf: repositoryFile("baseline/test-profiles/onboarding-synthetic-v1.yaml"), encoding: .utf8)
        .components(separatedBy: .newlines)
    let section = try XCTUnwrap(lines.firstIndex(of: "synthetic_handoffs:"))
    let statesLine = try XCTUnwrap(lines[section...].firstIndex { $0.trimmingCharacters(in: .whitespaces) == "states:" })
    return Set(lines[(statesLine + 1)...].prefix { $0.trimmingCharacters(in: .whitespaces).hasPrefix("-") }.map {
        $0.split(separator: "-", maxSplits: 1)[1].trimmingCharacters(in: .whitespaces)
    })
}

private func readRightsDispositionsFromCanon() throws -> Set<String> {
    let selfCare = try String(contentsOf: repositoryFile("docs/components/app-selfcare.md"), encoding: .utf8)
    let appIOS = try String(contentsOf: repositoryFile("docs/components/app-ios.md"), encoding: .utf8)
    let exact = try captures(#"hand-off/(accepted)/partial/retained/processor-pending/completed"#, selfCare)
    try requireTest(exact == ["accepted"], "APP-SELFCARE CTR-042 disposition canon is absent")
    try requireTest(
        appIOS.contains("initiation/acceptance/partial/retained/processor-pending/completed"),
        "APP-IOS CTR-042 disposition canon is absent"
    )
    return canonRightsDispositions
}

private func captures(_ pattern: String, _ text: String) throws -> [String] {
    let regex = try NSRegularExpression(pattern: pattern)
    guard let match = regex.firstMatch(in: text, range: NSRange(text.startIndex..<text.endIndex, in: text)) else {
        throw TestFailure.message("expected text pattern is absent")
    }
    return (1..<match.numberOfRanges).map { index in
        let range = Range(match.range(at: index), in: text)!
        return String(text[range])
    }
}
private func matchRange(_ pattern: String, _ text: String) throws -> Range<Int> {
    let regex = try NSRegularExpression(pattern: pattern)
    guard let match = regex.firstMatch(in: text, range: NSRange(text.startIndex..<text.endIndex, in: text)) else {
        throw TestFailure.message("expected text range is absent")
    }
    return match.range.location..<(match.range.location + match.range.length)
}

private func coreSource(_ name: String) throws -> String {
    try String(contentsOf: packageRoot().appendingPathComponent("Sources/IOSWalletCore/\(name)"), encoding: .utf8)
}
private func packageRoot() -> URL {
    URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
}
private func repositoryFile(_ relative: String) -> URL {
    let workspace = URL(fileURLWithPath: "/workspace").appendingPathComponent(relative)
    if FileManager.default.fileExists(atPath: workspace.path) { return workspace }
    var cursor = packageRoot()
    while cursor.path != "/" {
        let candidate = cursor.appendingPathComponent(relative)
        if FileManager.default.fileExists(atPath: candidate.path) { return candidate }
        cursor.deleteLastPathComponent()
    }
    return workspace
}

private func b64(seed: Int, count: Int) -> String {
    WalletEncoding.base64URL(Data((0..<count).map { UInt8(truncatingIfNeeded: seed + $0) }))
}
private func digest(_ value: String) -> String { digest(Data(value.utf8)) }
private func digest(_ value: Data) -> String { WalletEncoding.lowercaseHex(try! WalletCrypto.sha256(value)) }

private extension UInt8 {
    static func ^= (left: inout UInt8, right: UInt8) { left = left ^ right }
}
