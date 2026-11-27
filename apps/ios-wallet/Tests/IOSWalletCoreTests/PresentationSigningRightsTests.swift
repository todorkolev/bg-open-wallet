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
private let proximityCanon = try! ProximityCanonProfile.load()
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

    func testBGOW00179CanonRejectsDuplicatedRequestedElementsMember() throws {
        try assertProximityCanonRejected(insertAfterCanonicalLine(
            try ProximityCanonProfile.canonicalDocumentLines(),
            anchor: "        intent_to_retain: false",
            inserted: ["    requested_elements:", "      family_name:", "        intent_to_retain: false"]
        ))
    }

    func testBGOW00179CanonRejectsAgeOver18KeyWithoutColon() throws {
        try assertProximityCanonRejected(replaceCanonicalLine(
            try ProximityCanonProfile.canonicalDocumentLines(),
            original: "      age_over_18:", replacement: "      age_over_18"
        ))
    }

    func testBGOW00179CanonRejectsDuplicatedProximitySectionHeader() throws {
        try assertProximityCanonRejected(insertAfterCanonicalLine(
            try ProximityCanonProfile.canonicalDocumentLines(),
            anchor: "  iso_18013_5_proximity:", inserted: ["  iso_18013_5_proximity:"]
        ))
    }

    func testBGOW00179CanonRejectsDuplicatedScalarMember() throws {
        try assertProximityCanonRejected(insertAfterCanonicalLine(
            try ProximityCanonProfile.canonicalDocumentLines(),
            anchor: "    session_aead: AES_256_GCM_128_BIT_TAG",
            inserted: ["    session_aead: AES_256_GCM_128_BIT_TAG"]
        ))
    }

    func testBGOW00179CanonRejectsReorderedRequestedElementsBlock() throws {
        try assertProximityCanonRejected(reorderRequestedElementsBeforeNamespace(
            try ProximityCanonProfile.canonicalDocumentLines()
        ))
    }

    func testBGOW00179CanonRejectsAbsentScalarMember() throws {
        try assertProximityCanonRejected(removeCanonicalLine(
            try ProximityCanonProfile.canonicalDocumentLines(),
            original: "    session_aead: AES_256_GCM_128_BIT_TAG"
        ))
    }

    func testBGOW00179CanonRejectsUnexpectedScalarWhitespace() throws {
        try assertProximityCanonRejected(replaceCanonicalLine(
            try ProximityCanonProfile.canonicalDocumentLines(),
            original: "    session_aead: AES_256_GCM_128_BIT_TAG",
            replacement: "    session_aead:  AES_256_GCM_128_BIT_TAG"
        ))
    }

    func testBGOW00179CanonProfileWalletOwnedQRNullHandoverECDHHKDFAES256GCMSession() throws {
        XCTAssertEqual(WalletOwnedMdocEngagement.deviceEngagementVersion, proximityCanon.engagementVersion)
        XCTAssertEqual(WalletOwnedMdocEngagement.cipherSuite, proximityCanon.cipherSuite)
        XCTAssertEqual(WalletOwnedMdocEngagement.handover, proximityCanon.handover)
        XCTAssertEqual(WalletOwnedMdocEngagement.transport, proximityCanon.transport)
        XCTAssertEqual(EstablishedMdocSession.sessionKeyBits, proximityCanon.sessionKeyBits)
        XCTAssertEqual(EstablishedMdocSession.sessionKeyBits, proximityCanon.aeadKeyBits)
        XCTAssertEqual(EstablishedMdocSession.authenticationTagBits, proximityCanon.tagBits)
        XCTAssertEqual(EstablishedMdocSession.countersStartAt, proximityCanon.countersStartAt)
        XCTAssertEqual(EstablishedMdocSession.finalSessionStatus, proximityCanon.finalSessionStatus)
        XCTAssertEqual(ProximityPresentationClient.deviceResponseStatus, proximityCanon.deviceResponseStatus)
        XCTAssertEqual(DisclosureMinimizer.ageDocumentType, proximityCanon.documentType)
        XCTAssertEqual(DisclosureMinimizer.ageDocumentType, proximityCanon.namespace)
        XCTAssertEqual(DisclosureMinimizer.ageAttribute, proximityCanon.attribute)
        XCTAssertFalse(proximityCanon.intentToRetain)

        let engagement = try WalletOwnedMdocEngagement.start()
        let second = try WalletOwnedMdocEngagement.start()
        XCTAssertTrue(engagement.qrURI.hasPrefix("mdoc:"))
        XCTAssertEqual(
            try WalletEncoding.decodeBase64URL(
                String(engagement.qrURI.dropFirst("mdoc:".count)), field: "DeviceEngagement"),
            engagement.encodedDeviceEngagement)
        XCTAssertNotEqual(engagement.bleServiceUUID, second.bleServiceUUID)
        XCTAssertNotEqual(engagement.walletSessionPublicKey.spkiDER, second.walletSessionPublicKey.spkiDER)
        try assertDeviceEngagementStructure(engagement, canon: proximityCanon)

        let readerSession = try WalletECDSA.generate()
        let channel = try engagement.establish(readerSessionPublicKey: readerSession.publicKey)
        try assertSessionTranscriptStructure(
            channel.sessionTranscript, engagement: engagement.encodedDeviceEngagement)
        var shared = try WalletECDSA.sharedSecret(
            privateKey: readerSession, peerPublicKey: engagement.walletSessionPublicKey)
        defer { shared.resetBytes(in: shared.indices) }
        let salt = try WalletCrypto.sha256(
            Data([0xd8, 0x18]) + CborEncoding.bytes(channel.sessionTranscript))
        let skReader = try proximityHKDF(inputKey: shared, salt: salt, info: "SKReader")
        let skDevice = try proximityHKDF(inputKey: shared, salt: salt, info: "SKDevice")
        XCTAssertEqual(skReader.count * 8, proximityCanon.sessionKeyBits)
        XCTAssertEqual(skDevice.count * 8, proximityCanon.sessionKeyBits)
        XCTAssertNotEqual(skReader, skDevice)

        let requestBytes = CborEncoding.map([
            (CborEncoding.text("docType"), CborEncoding.text(proximityCanon.documentType)),
            (CborEncoding.text("nameSpaces"), CborEncoding.map([
                (CborEncoding.text(proximityCanon.documentType), CborEncoding.map([
                    (CborEncoding.text(proximityCanon.attribute), Data([0xf4]))
                ]))
            ])),
        ])
        let encryptedRequest = try channel.encryptReaderRequest(requestBytes)
        XCTAssertNil(encryptedRequest.status)
        XCTAssertEqual(
            try proximityDecrypt(skReader, direction: 0, sealed: encryptedRequest.ciphertextAndTag),
            requestBytes)
        var requestSessionReader = SwiftSessionCBORReader(encryptedRequest.encoded)
        XCTAssertEqual(try requestSessionReader.mapCount(), 1)
        XCTAssertEqual(try requestSessionReader.text(), "data")
        XCTAssertEqual(try requestSessionReader.bytes(), encryptedRequest.ciphertextAndTag)
        XCTAssertTrue(requestSessionReader.finished)

        let responseBytes = CborEncoding.map([
            (CborEncoding.text("status"), CborEncoding.integer(Int64(proximityCanon.deviceResponseStatus))),
            (CborEncoding.text("docType"), CborEncoding.text(proximityCanon.documentType)),
            (CborEncoding.text(proximityCanon.attribute), Data([0xf5])),
        ])
        let encryptedResponse = try channel.encryptDeviceResponse(responseBytes)
        XCTAssertEqual(encryptedResponse.status, proximityCanon.finalSessionStatus)
        XCTAssertEqual(
            try proximityDecrypt(skDevice, direction: 1, sealed: encryptedResponse.ciphertextAndTag),
            responseBytes)
        var responseSessionReader = SwiftSessionCBORReader(encryptedResponse.encoded)
        XCTAssertEqual(try responseSessionReader.mapCount(), 2)
        XCTAssertEqual(try responseSessionReader.text(), "data")
        XCTAssertEqual(try responseSessionReader.bytes(), encryptedResponse.ciphertextAndTag)
        XCTAssertEqual(try responseSessionReader.text(), "status")
        XCTAssertEqual(try responseSessionReader.integer(), Int64(proximityCanon.finalSessionStatus))
        XCTAssertTrue(responseSessionReader.finished)
        XCTAssertThrowsError(try channel.encryptReaderRequest(requestBytes))
        XCTAssertThrowsError(try channel.encryptDeviceResponse(responseBytes))

        let readerAuth = try WalletECDSA.generate()
        let readerChain = try X509SyntheticIssuer.issue(
            publicKey: readerAuth.publicKey,
            options: SyntheticLeafOptions(purpose: .readerAuth), now: claimedSigningTime)
        let deviceAuth = try WalletECDSA.generate()
        let four = try ProximitySessionBinding(
            walletSessionPublicKey: engagement.walletSessionPublicKey,
            readerSessionPublicKey: readerSession.publicKey,
            readerLeafCertificate: readerChain.leaf,
            credentialDeviceAuthPublicKey: deviceAuth.publicKey)
        XCTAssertEqual(Set([
            four.walletSessionKeyJKT, four.readerSessionKeyJKT,
            four.readerAuthLeafSPKISHA256, four.credentialDeviceAuthKeyJKT,
        ]).count, 4)
        XCTAssertTrue(proximityCanon.forbiddenSurfaces.isSuperset(of: [
            "NFC", "WIFI_AWARE", "BLE_L2CAP", "REVERSE_RETRIEVAL", "SERVER_RETRIEVAL", "DEVICE_MAC",
        ]))
        let readerBinding = HolderReaderBinding(
            rpID: "rp-syn-age-check", serviceInstanceID: "rp-syn-age-check-v1",
            certificateReference: "reader-leaf-v1", keyPurpose: .readerAuthOnly)
        let readerAuthentication = channel.sessionTranscript
        let readerAuthenticationCOSE = try CoseSign1.signDetached(
            readerAuthentication, key: readerAuth)
        let deviceAuthentication = Data(
            "DeviceAuthentication(SessionTranscript,DocType,DeviceNameSpaces)".utf8)
        let prohibitedRequest = proximityRequest(
            session: four, readerBinding: readerBinding, transcript: readerAuthentication,
            readerAuthCOSE: readerAuthenticationCOSE, readerChain: readerChain,
            deviceAuthentication: deviceAuthentication)
        let deviceSigner = DeviceAuthenticationKey(key: deviceAuth)
        for transport in [
            ProximityTransport.nfc, .wifiAware, .bleL2CAP, .reverseRetrieval,
        ] {
            assertRejectedProximityReason(
                prohibitedRequest.withTransport(transport), signer: deviceSigner,
                expected: "proximity transport downgrade is prohibited")
        }
        assertRejectedProximityReason(
            prohibitedRequest.withRoundTrips(2), signer: deviceSigner,
            expected: "proximity presentation permits one request and response")
        assertRejectedProximityReason(
            prohibitedRequest.withRequestedAttributes([proximityCanon.attribute, "family_name"]),
            signer: deviceSigner, expected: "proximity request is not minimal")
        assertRejectedProximityReason(
            prohibitedRequest.withIntentToRetain(true), signer: deviceSigner,
            expected: "proximity retention intent is prohibited")
        let source = try coreSource("Presentation.swift")
        for forbiddenEntryPoint in [
            "startNFC(", "startWiFiAware(", "startL2CAP(", "startReverseRetrieval(",
            "startServerRetrieval(", "deviceMAC(",
        ] {
            XCTAssertFalse(source.contains(forbiddenEntryPoint))
        }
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

private func assertProximityCanonRejected(_ lines: [String], file: StaticString = #filePath, line: UInt = #line) throws {
    XCTAssertThrowsError(try ProximityCanonProfile.parse(lines), file: file, line: line)
}

private func replaceCanonicalLine(
    _ lines: [String], original: String, replacement: String
) throws -> [String] {
    let matches = lines.indices.filter { lines[$0] == original }
    try requireTest(matches.count == 1, "canon mutation source line is absent or repeated: \(original)")
    var result = lines
    result[matches[0]] = replacement
    return result
}

private func removeCanonicalLine(_ lines: [String], original: String) throws -> [String] {
    let matches = lines.indices.filter { lines[$0] == original }
    try requireTest(matches.count == 1, "canon mutation source line is absent or repeated: \(original)")
    var result = lines
    result.remove(at: matches[0])
    return result
}

private func insertAfterCanonicalLine(
    _ lines: [String], anchor: String, inserted: [String]
) throws -> [String] {
    let matches = lines.indices.filter { lines[$0] == anchor }
    try requireTest(matches.count == 1, "canon mutation anchor is absent or repeated: \(anchor)")
    var result = lines
    result.insert(contentsOf: inserted, at: matches[0] + 1)
    return result
}

private func reorderRequestedElementsBeforeNamespace(_ lines: [String]) throws -> [String] {
    guard let requested = lines.firstIndex(of: "    requested_elements:"),
          lines.indices.contains(requested + 2),
          lines[requested + 1] == "      age_over_18:",
          lines[requested + 2] == "        intent_to_retain: false"
    else { throw TestFailure.message("canonical requested_elements mutation block is absent") }
    var result = lines
    let block = Array(result[requested..<(requested + 3)])
    result.removeSubrange(requested..<(requested + 3))
    guard let namespace = result.firstIndex(of: "    requested_namespace: eu.europa.ec.av.1") else {
        throw TestFailure.message("canonical requested_namespace mutation anchor is absent")
    }
    result.insert(contentsOf: block, at: namespace)
    return result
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
        transport: ProximityTransport? = nil, finalStatus: Int? = nil,
        requestedAttributes: Set<String>? = nil, intentToRetain: Bool? = nil,
        roundTrips: Int? = nil
    ) -> ProximityPresentationRequest {
        ProximityPresentationRequest(
            sessionBinding: sessionBinding, readerBinding: readerBinding,
            readerAuthenticationBytes: readerAuthenticationBytes,
            detachedReaderAuthCoseSign1: replaceReaderCOSE ? readerCOSE! : detachedReaderAuthCoseSign1,
            readerCertificateChain: readerChain ?? readerCertificateChain,
            acceptedRPAccessRoot: acceptedRPAccessRoot,
            deviceAuthenticationBytes: deviceAuthenticationBytes,
            transport: transport ?? self.transport, documentType: documentType, namespace: namespace,
            requestedAttributes: requestedAttributes ?? self.requestedAttributes,
            intentToRetain: intentToRetain ?? self.intentToRetain,
            roundTrips: roundTrips ?? self.roundTrips,
            roundTripMillis: roundTripMillis, releaseMillis: releaseMillis,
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
    func withRequestedAttributes(_ value: Set<String>) -> ProximityPresentationRequest {
        replacing(requestedAttributes: value)
    }
    func withIntentToRetain(_ value: Bool) -> ProximityPresentationRequest { replacing(intentToRetain: value) }
    func withRoundTrips(_ value: Int) -> ProximityPresentationRequest { replacing(roundTrips: value) }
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

private func assertRejectedProximityReason(
    _ request: ProximityPresentationRequest,
    signer: DeviceAuthenticationSigning,
    expected: String
) {
    do {
        try rejectedProximity(request, signer: signer)
        XCTFail("prohibited proximity surface was accepted")
    } catch let error as WalletContractError {
        XCTAssertEqual(error.description, expected)
    } catch {
        XCTFail("prohibited proximity surface reached unexpected error: \(error)")
    }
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

struct PadesInspection {
    let signedAttributeOIDs: Set<String>
    let signatureVerified: Bool
    let signingCertificateV2DER: Data
}

func inspectPades(_ pdf: Data, expectedDate: String, leafDER expectedLeaf: Data? = nil) throws -> PadesInspection {
    guard let text = String(data: pdf, encoding: .isoLatin1) else {
        throw TestFailure.message("PDF is not ISO-8859-1")
    }
    try requireTest(text.contains("/Type /Sig") && text.contains("/Filter /Adobe.PPKLite") &&
                    text.contains("/SubFilter /ETSI.CAdES.detached"), "PDF signature dictionary is absent")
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
    try requireTest(contentsStart - 1 == range[1] && contentsEnd + 1 == range[2], "PDF Contents does not match ByteRange gap")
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
    let attributeValue = try attributes["1.2.840.113549.1.9.16.2.47"]![1].children().only()
    let certs = try attributeValue.children().only()
    let essCertID = try certs.children().only()
    let certHash = try essCertID.children().only()
    try requireTest([attributeValue.tag, certs.tag, essCertID.tag, certHash.tag] == [0x30, 0x30, 0x30, 0x04],
                    "CMS SigningCertificateV2 must contain certs, ESSCertIDv2 and certHash")
    let certificateDigest = certHash.content
    guard let leafDER = try certificates.first(where: { try WalletCrypto.sha256($0) == certificateDigest }) else {
        throw TestFailure.message("signing-certificate-v2 does not identify a certificate")
    }
    if let expectedLeaf { try requireTest(expectedLeaf == leafDER, "CMS synthetic leaf is absent") }
    var signedAttributesDER = attributesNode.encoded
    signedAttributesDER[signedAttributesDER.startIndex] = 0x31
    let publicKey = try extractLeafPublicKey(leafDER)
    let verified = WalletECDSA.verifyDER(signerFields[5].content, data: signedAttributesDER, publicKey: publicKey)
    try requireTest(verified, "CMS ECDSA signature does not verify")
    return PadesInspection(signedAttributeOIDs: Set(attributes.keys), signatureVerified: verified,
                           signingCertificateV2DER: attributeValue.encoded)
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

private struct ProximityCanonProfile {
    let engagementVersion: String
    let cipherSuite: Int
    let handover: String
    let transport: String
    let sessionKeyBits: Int
    let aeadKeyBits: Int
    let tagBits: Int
    let countersStartAt: Int
    let finalSessionStatus: Int
    let deviceResponseStatus: Int
    let documentType: String
    let namespace: String
    let attribute: String
    let intentToRetain: Bool
    let forbiddenSurfaces: Set<String>

    private static let expectedMemberOrder = [
        "specification", "profile_classification", "flow", "wallet_role", "verifier_role",
        "device_request_version", "device_engagement_version", "engagement", "engagement_owner",
        "qr_direction", "handover", "cipher_suite", "ephemeral_curve", "session_keys", "session_aead",
        "counters_start_at", "transport", "ble_service_uuid_owner", "ble_advertiser",
        "ble_connection_initiator", "wallet_ble_role", "reader_ble_role", "service_uuid",
        "service_uuid_and_gatt_handle_reuse", "device_session_ephemeral_key",
        "reader_session_ephemeral_key", "reader_auth_signing_key",
        "reader_auth_key_reuse_for_session_ecdh", "credential_device_auth_key",
        "cross_purpose_key_reuse", "max_request_response_round_trips", "device_response_status",
        "final_session_data_sender", "final_session_data_contains", "final_session_data_status",
        "separate_reader_termination_message", "transport_specific_termination", "server_retrieval",
        "nfc_engagement", "nfc_retrieval", "wifi_aware", "ble_l2cap", "reverse_engagement",
        "origin_info", "capability_extensions", "request_info", "doc_requests", "requested_doc_type",
        "requested_namespace", "requested_elements", "reader_authentication", "reader_auth_cose",
        "reader_auth_payload", "reader_auth_x5chain", "reader_certificate_profile",
        "reader_certificate_key_usage", "reader_certificate_extended_key_usage_oid",
        "reader_projection_binding", "device_authentication", "device_engagement_ttl_seconds",
        "ble_connection_timeout_seconds", "session_timeout_seconds", "runtime_network_calls",
        "transport_or_profile_downgrade",
    ]
    private static let quotedMembers: Set<String> = [
        "device_request_version", "device_engagement_version",
    ]

    static func load() throws -> ProximityCanonProfile {
        try parse(canonicalDocumentLines())
    }

    static func canonicalDocumentLines() throws -> [String] {
        let file: URL
        if let override = ProcessInfo.processInfo.environment["BGOW_PROXIMITY_CANON"] {
            file = URL(fileURLWithPath: override)
        } else {
            file = repositoryFile("baseline/test-profiles/onboarding-synthetic-v1.yaml")
        }
        return try String(contentsOf: file, encoding: .utf8).components(separatedBy: .newlines)
    }

    static func parse(_ lines: [String]) throws -> ProximityCanonProfile {
        let starts = lines.indices.filter { lines[$0] == "  iso_18013_5_proximity:" }
        guard starts.count == 1 else {
            throw TestFailure.message("canonical proximity section absent or repeated")
        }
        let start = starts[0]
        guard let nextSection = lines[(start + 1)...].firstIndex(where: {
            !$0.isEmpty && $0.prefix { $0 == " " }.count <= 2
        }), nextSection > start + 2, lines[nextSection] == "mdoc_issuer_auth:",
            lines[nextSection - 1].isEmpty, !lines[nextSection - 2].isEmpty
        else { throw TestFailure.message("canonical proximity section boundary is malformed") }
        let section = Array(lines[(start + 1)..<(nextSection - 1)])
        var members: [String] = []
        var scalars: [String: String] = [:]
        var attribute: String?
        var intentToRetain: Bool?
        var index = 0
        while index < section.count {
            let line = section[index]
            if line == "    requested_elements:" {
                guard !members.contains("requested_elements") else {
                    throw TestFailure.message("canonical proximity member repeated: requested_elements")
                }
                members.append("requested_elements")
                guard index + 2 < section.count,
                      let element = section[index + 1].wholeMatch(of: /^      ([a-z][a-z0-9_]*):$/),
                      let intent = section[index + 2].wholeMatch(
                        of: /^        intent_to_retain: (true|false)$/)
                else { throw TestFailure.message("canonical requested_elements block is malformed") }
                attribute = String(element.1)
                intentToRetain = intent.1 == "true"
                index += 3
                continue
            }
            guard let match = line.wholeMatch(
                of: /^    ([a-z][a-z0-9_]*): ("[A-Za-z0-9_.-]+"|[A-Za-z0-9_.-]+)$/)
            else { throw TestFailure.message("canonical proximity member grammar is malformed: \(line)") }
            let key = String(match.1)
            guard !members.contains(key) else {
                throw TestFailure.message("canonical proximity member repeated: \(key)")
            }
            members.append(key)
            let encoded = String(match.2)
            guard quotedMembers.contains(key) == encoded.hasPrefix("\"") else {
                throw TestFailure.message("canonical proximity scalar quoting is malformed: \(key)")
            }
            scalars[key] = encoded.hasPrefix("\"")
                ? String(encoded.dropFirst().dropLast())
                : encoded
            index += 1
        }
        guard members == expectedMemberOrder else {
            throw TestFailure.message("canonical proximity members are absent, unexpected, or reordered")
        }
        func scalar(_ key: String) throws -> String {
            guard let value = scalars[key] else {
                throw TestFailure.message("canonical proximity scalar is absent: \(key)")
            }
            return value
        }
        let aead = try scalar("session_aead").wholeMatch(of: /AES_(\d+)_GCM_(\d+)_BIT_TAG/)
        guard let aead else { throw TestFailure.message("canonical AEAD is unsupported") }
        let keyRule = try scalar("session_keys").wholeMatch(
            of: /ECDH_P256_HKDF_SHA256_(\d+)_BIT_SKDEVICE_SKREADER/)
        guard let keyRule else { throw TestFailure.message("canonical session keys are unsupported") }
        let flow = try scalar("flow")
        let engagement = try scalar("engagement")
        let engagementOwner = try scalar("engagement_owner")
        let qrDirection = try scalar("qr_direction")
        let bleAdvertiser = try scalar("ble_advertiser")
        let bleInitiator = try scalar("ble_connection_initiator")
        let walletBLERole = try scalar("wallet_ble_role")
        let readerBLERole = try scalar("reader_ble_role")
        guard flow == "DEVICE_RETRIEVAL_FORWARD_ENGAGEMENT",
              engagement == "QR_MDOC_URI_BASE64URL_NO_PADDING",
              engagementOwner == "MDOC_WALLET",
              qrDirection == "WALLET_DISPLAYS_READER_SCANS",
              bleAdvertiser == "MDOC_WALLET", bleInitiator == "MDOC_READER",
              walletBLERole == "PERIPHERAL_SERVER", readerBLERole == "CENTRAL_CLIENT"
        else { throw TestFailure.message("canonical forward wallet-owned QR engagement is unsupported") }
        var forbidden = Set<String>()
        if try scalar("server_retrieval") == "PROHIBITED" { forbidden.insert("SERVER_RETRIEVAL") }
        if try scalar("nfc_engagement") == "DISABLED", try scalar("nfc_retrieval") == "DISABLED" { forbidden.insert("NFC") }
        if try scalar("wifi_aware") == "DISABLED" { forbidden.insert("WIFI_AWARE") }
        if try scalar("ble_l2cap") == "DISABLED" { forbidden.insert("BLE_L2CAP") }
        if try scalar("reverse_engagement") == "DISABLED" { forbidden.insert("REVERSE_RETRIEVAL") }
        if try scalar("device_authentication") == "DEVICE_SIGNATURE_ES256_ONLY" { forbidden.insert("DEVICE_MAC") }
        guard let attribute, let intentToRetain else {
            throw TestFailure.message("canonical requested_elements block is absent")
        }
        return try ProximityCanonProfile(
            engagementVersion: scalar("device_engagement_version"),
            cipherSuite: Int(scalar("cipher_suite"))!, handover: scalar("handover"),
            transport: scalar("transport"), sessionKeyBits: Int(keyRule.1)!,
            aeadKeyBits: Int(aead.1)!, tagBits: Int(aead.2)!,
            countersStartAt: Int(scalar("counters_start_at"))!,
            finalSessionStatus: Int(scalar("final_session_data_status"))!,
            deviceResponseStatus: Int(scalar("device_response_status"))!,
            documentType: scalar("requested_doc_type"),
            namespace: scalar("requested_namespace"),
            attribute: attribute,
            intentToRetain: intentToRetain,
            forbiddenSurfaces: forbidden)
    }
}

private struct SwiftSessionCBORReader {
    private let data: Data
    private var offset = 0
    init(_ data: Data) { self.data = data }
    var finished: Bool { offset == data.count }
    mutating func arrayCount() throws -> Int { Int(try head(expectedMajor: 4)) }
    mutating func mapCount() throws -> Int { Int(try head(expectedMajor: 5)) }
    mutating func bytes() throws -> Data {
        let count = Int(try head(expectedMajor: 2))
        try requireTest(offset + count <= data.count, "truncated CBOR bytes")
        defer { offset += count }
        return Data(data[offset..<(offset + count)])
    }
    mutating func text() throws -> String {
        let count = Int(try head(expectedMajor: 3))
        try requireTest(offset + count <= data.count, "truncated CBOR text")
        defer { offset += count }
        guard let value = String(data: data[offset..<(offset + count)], encoding: .utf8) else {
            throw TestFailure.message("invalid CBOR UTF-8")
        }
        return value
    }
    mutating func integer() throws -> Int64 {
        let first = try byte()
        let major = first >> 5
        let value = try length(Int(first & 31))
        if major == 0 { return Int64(value) }
        if major == 1 { return -1 - Int64(value) }
        throw TestFailure.message("CBOR value is not an integer")
    }
    mutating func tag() throws -> UInt64 { try head(expectedMajor: 6) }
    mutating func boolean() throws -> Bool {
        let value = try byte()
        if value == 0xf4 { return false }
        if value == 0xf5 { return true }
        throw TestFailure.message("CBOR value is not Boolean")
    }
    mutating func null() throws { try requireTest(try byte() == 0xf6, "CBOR value is not null") }
    private mutating func head(expectedMajor: UInt8) throws -> UInt64 {
        let first = try byte()
        try requireTest(first >> 5 == expectedMajor, "unexpected CBOR major type")
        return try length(Int(first & 31))
    }
    private mutating func length(_ additional: Int) throws -> UInt64 {
        switch additional {
        case 0...23: return UInt64(additional)
        case 24: return UInt64(try byte())
        case 25: return (UInt64(try byte()) << 8) | UInt64(try byte())
        case 26:
            return (UInt64(try byte()) << 24) | (UInt64(try byte()) << 16)
                | (UInt64(try byte()) << 8) | UInt64(try byte())
        default: throw TestFailure.message("unsupported CBOR length")
        }
    }
    private mutating func byte() throws -> UInt8 {
        try requireTest(offset < data.count, "truncated CBOR")
        defer { offset += 1 }
        return data[offset]
    }
}

private func assertDeviceEngagementStructure(
    _ engagement: WalletOwnedMdocEngagement, canon: ProximityCanonProfile
) throws {
    var reader = SwiftSessionCBORReader(engagement.encodedDeviceEngagement)
    try requireTest(try reader.mapCount() == 3, "DeviceEngagement map cardinality")
    try requireTest(try reader.integer() == 0 && reader.text() == canon.engagementVersion, "DeviceEngagement version")
    try requireTest(try reader.integer() == 1 && reader.arrayCount() == 2, "DeviceEngagement security")
    try requireTest(try reader.integer() == Int64(canon.cipherSuite) && reader.tag() == 24, "DeviceEngagement cipher suite")
    var walletKey = SwiftSessionCBORReader(try reader.bytes())
    try requireTest(try walletKey.mapCount() == 4, "DeviceEngagement COSE key")
    try requireTest(try walletKey.integer() == 1 && walletKey.integer() == 2, "COSE kty")
    try requireTest(try walletKey.integer() == -1 && walletKey.integer() == 1, "COSE curve")
    try requireTest(try walletKey.integer() == -2 && walletKey.bytes().count == 32, "COSE x")
    try requireTest(try walletKey.integer() == -3 && walletKey.bytes().count == 32 && walletKey.finished, "COSE y")
    try requireTest(try reader.integer() == 2 && reader.arrayCount() == 1 && reader.arrayCount() == 3, "retrieval methods")
    try requireTest(try reader.integer() == 2 && reader.integer() == 1 && reader.mapCount() == 3, "BLE GATT method")
    try requireTest(try reader.integer() == 0 && reader.boolean() == true, "BLE wallet-peripheral mode")
    try requireTest(try reader.integer() == 1 && reader.boolean() == false, "BLE central-client mode")
    let uuidBytes = try WalletEncoding.decodeHex(
        engagement.bleServiceUUID.replacingOccurrences(of: "-", with: ""), field: "BLE service UUID")
    try requireTest(uuidBytes.count == 16, "BLE service UUID length")
    try requireTest(try reader.integer() == 10 && reader.bytes() == uuidBytes && reader.finished, "BLE service UUID")
}

private func assertSessionTranscriptStructure(_ transcript: Data, engagement: Data) throws {
    var reader = SwiftSessionCBORReader(transcript)
    try requireTest(try reader.arrayCount() == 3, "SessionTranscript cardinality")
    try requireTest(try reader.tag() == 24 && reader.bytes() == engagement, "DeviceEngagementBytes binding")
    try requireTest(try reader.tag() == 24, "EReaderKeyBytes tag")
    var readerKey = SwiftSessionCBORReader(try reader.bytes())
    try requireTest(try readerKey.mapCount() == 4, "EReaderKey COSE map")
    for _ in 0..<2 { _ = try readerKey.integer(); _ = try readerKey.integer() }
    for _ in 0..<2 { _ = try readerKey.integer(); try requireTest(try readerKey.bytes().count == 32, "EReaderKey coordinate") }
    try requireTest(readerKey.finished, "EReaderKey trailing bytes")
    try reader.null()
    try requireTest(reader.finished, "SessionTranscript trailing bytes")
}

private func proximityHKDF(inputKey: Data, salt: Data, info: String) throws -> Data {
    let extract = try WalletCrypto.hmacSHA256(key: salt, data: inputKey)
    return try WalletCrypto.hmacSHA256(key: extract, data: Data(info.utf8) + Data([1]))
}

private func proximityDecrypt(_ key: Data, direction: UInt32, sealed: Data) throws -> Data {
    try requireTest(sealed.count >= 16, "AES-GCM ciphertext is shorter than tag")
    let nonce = uint32Data(0) + uint32Data(direction) + uint32Data(1)
    return try WalletCrypto.aesGCMDecrypt(
        key: key, iv: nonce, aad: Data(), ciphertext: Data(sealed.dropLast(16)),
        tag: Data(sealed.suffix(16)))
}

private func uint32Data(_ value: UInt32) -> Data {
    withUnsafeBytes(of: value.bigEndian) { Data($0) }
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
