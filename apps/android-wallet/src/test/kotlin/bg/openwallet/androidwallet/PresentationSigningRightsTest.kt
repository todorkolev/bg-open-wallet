package bg.openwallet.androidwallet

import java.io.ByteArrayInputStream
import java.io.File
import java.math.BigInteger
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

private const val canonAgeAttribute = "age_over_18"
private const val canonAgeDocumentType = "eu.europa.ec.av.1"
private const val canonRequestUriTtlSeconds = 300L
private const val canonMinimumReleaseMillis = 5_000L
private const val canonMaximumReleaseMillis = 5_100L
private const val canonMaximumRoundTripMillis = 30_000L
private const val canonPadesProfile = "PAdES Baseline B-B"
private const val canonPadesAlgorithm = "ECDSA P-256/SHA-256"
private const val canonSigningChallengeBits = 256
private const val canonSigningChallengeSeconds = 300L
private const val canonMaximumLeafValidityDays = 30
private const val canonChallengeProofType = "application/vnd.bg-open-wallet.device-certificate-challenge-proof.v1+jws"
private const val canonChallengeProofDomain = "BGOW_DEVICE_CERTIFICATE_CHALLENGE_V1"
private val claimedSigningTime = Instant.parse("2026-08-27T09:46:31Z")
private val pdfDateParser = DateTimeFormatter.ofPattern("yyyyMMddHHmmss").withZone(ZoneOffset.UTC)

private val canonValidationResults = setOf("VALID", "INVALID", "INDETERMINATE", "INVALID_REVOKED")
private val canonPoolStates = setOf("AVAILABLE", "RESERVED", "CONSUMING", "CONSUMED")
private val proximityCanon = ProximityCanon.load()

internal val presentationSigningRightsRegressions = listOf(
    Regression("disclosure authorization snapshots claims and can be consumed once across threads", 1) {
        val claims = linkedSetOf("family_name")
        val policy = digestPsr("consent-policy")
        val authorization = disclosureAuthorization(policy, claims, 1_001)
        claims.clear()
        claims += "given_name"
        check(authorization.chosenAttributes == setOf("family_name"))
        check(runCatching { (authorization.chosenAttributes as MutableSet<String>).clear() }.isFailure)
        assertPsrFails { authorization.consume(policy, claims, 1_002) }

        val start = CountDownLatch(1)
        Executors.newFixedThreadPool(8).use { executor ->
            val consumers = List(8) {
                executor.submit<Boolean> {
                    check(start.await(5, TimeUnit.SECONDS))
                    runCatching { authorization.consume(policy, setOf("family_name"), 1_002) }.isSuccess
                }
            }
            start.countDown()
            check(consumers.count { it.get(5, TimeUnit.SECONDS) } == 1)
        }
    },
    Regression("one proximity engagement creates one channel and erases both directional keys on close", 1) {
        val engagement = WalletOwnedMdocEngagement.start()
        val reader = p256Pair()
        val start = CountDownLatch(1)
        Executors.newFixedThreadPool(8).use { executor ->
            val attempts = List(8) {
                executor.submit<EstablishedMdocSession?> {
                    check(start.await(5, TimeUnit.SECONDS))
                    runCatching { engagement.establish(reader.public) }.getOrNull()
                }
            }
            start.countDown()
            val channel = attempts.mapNotNull { it.get(5, TimeUnit.SECONDS) }.single()
            val keys = listOf("deviceKey", "readerKey").map { name ->
                EstablishedMdocSession::class.java.getDeclaredField(name).also { it.isAccessible = true }
                    .get(channel) as ByteArray
            }
            val expected = IllegalArgumentException("refused exchange")
            check(runCatching {
                channel.use {
                    check(keys.all { key -> key.any { byte -> byte != 0.toByte() } })
                    throw expected
                }
            }.exceptionOrNull() === expected)
            check(keys.all { key -> key.all { byte -> byte == 0.toByte() } })
            check(channel.sessionTranscript.all { it == 0.toByte() })
            check(runCatching { channel.encryptReaderRequest(byteArrayOf(1)) }.isFailure)
            check(runCatching { channel.encryptDeviceResponse(byteArrayOf(1)) }.isFailure)
            check(runCatching { engagement.establish(reader.public) }.isFailure)
            WalletOwnedMdocEngagement.start().establish(reader.public).use {
                check(it.encryptDeviceResponse(byteArrayOf(1)).status == EstablishedMdocSession.FINAL_SESSION_STATUS)
            }
        }
    },
    Regression("BGOW-001.30 AC1 online disclosure is fresh minimal byte-stable terminal and structurally silent", 12) {
        check(OnlinePresentationClient.REQUEST_URI_TTL_SECONDS == canonRequestUriTtlSeconds)
        check(DisclosureMinimizer.AGE_ATTRIBUTE == canonAgeAttribute)
        check(DisclosureMinimizer.AGE_DOCUMENT_TYPE == canonAgeDocumentType)
        check(DisclosureValueKind.entries.map(Enum<*>::name).toSet() == setOf("TEXT", "BOOLEAN"))
        check(OnlinePresentationState.entries.map(Enum<*>::name).toSet() ==
            setOf("REQUEST_FETCHED", "AUTHORIZED", "RESPONDED", "TERMINATED"))

        val openId4Vp = OpenId4VpFixture()
        val jar = openId4Vp.jar()
        val duplicate = OnlinePresentationClient()
        check(duplicate.fetch(openId4Vp.requestURI, openId4Vp.clientID, jar, openId4Vp.trust(), openId4Vp.now).body.contentEquals(jar))
        check(duplicate.fetch(openId4Vp.requestURI, openId4Vp.clientID, jar.copyOf(), openId4Vp.trust(), openId4Vp.now + 1).body.contentEquals(jar))
        val changed = jar.copyOf().also { it[it.lastIndex] = '!'.code.toByte() }
        check(duplicate.fetch(openId4Vp.requestURI, openId4Vp.clientID, changed, openId4Vp.trust(), openId4Vp.now + 1).status == PresentationFetchStatus.GONE)
        check(duplicate.fetch(openId4Vp.requestURI, openId4Vp.clientID, jar, openId4Vp.trust(), openId4Vp.now + 1).status == PresentationFetchStatus.GONE)

        val expired = OnlinePresentationClient()
        check(expired.fetch(openId4Vp.requestURI, openId4Vp.clientID, jar, openId4Vp.trust(), openId4Vp.now).status == PresentationFetchStatus.OK)
        check(expired.fetch(openId4Vp.requestURI, openId4Vp.clientID, jar, openId4Vp.trust(), openId4Vp.now + 299).status == PresentationFetchStatus.GONE)

        val online = OnlinePresentationClient()
        online.fetch(openId4Vp.requestURI, openId4Vp.clientID, jar, openId4Vp.trust(), openId4Vp.now)
        val cache = disclosureCache(mapOf(
            "family_name" to TextDisclosureValue("Synthetic"),
            "given_name" to TextDisclosureValue("Person"),
            "personal_administrative_number" to TextDisclosureValue("0000000000"),
        ))
        val onlineClaims = setOf("family_name", "given_name", "personal_administrative_number")
        val authorization = disclosureAuthorization(cache.signedPolicyDigest, onlineClaims, 1_001)
        val disclosure = online.authorize(cache, onlineClaims, onlineClaims, authorization, 1_002)
        check(disclosure.attributes.keys == onlineClaims)
        online.acceptResponse(digestPsr("accepted-online-response"))
        check(online.fetch(openId4Vp.requestURI, openId4Vp.clientID, jar, openId4Vp.trust(), openId4Vp.now + 1).status == PresentationFetchStatus.GONE)

        assertPsrFails { DisclosureAuthorization(psrB64(1, 16), cache.signedPolicyDigest, setOf("family_name"), 1_000, 1_100, false) }
        assertPsrFails {
            DisclosureMinimizer.authorize(
                cache,
                setOf("family_name"),
                setOf("family_name"),
                disclosureAuthorization(digestPsr("other-policy"), setOf("family_name"), 1_001),
                1_002,
            )
        }
        assertPsrFails {
            DisclosureMinimizer.authorize(
                cache,
                setOf("birth_date"),
                setOf(canonAgeAttribute),
                disclosureAuthorization(cache.signedPolicyDigest, setOf("birth_date"), 1_001),
                1_002,
            )
        }
        assertPsrFails {
            DisclosureMinimizer.authorize(
                cache,
                setOf("family_name"),
                setOf("family_name"),
                disclosureAuthorization(cache.signedPolicyDigest, setOf("family_name"), 900),
                1_201,
            )
        }
        assertPsrFails {
            DisclosureMinimizer.authorize(cache, setOf("family_name"), setOf("family_name"), authorization, 1_002)
        }

        listOf(OnlinePresentationClient::class.java, ProximityPresentationClient::class.java).forEach { type ->
            val methods = type.declaredMethods.map { it.name.lowercase() }
            check(methods.none { name -> listOf("connect", "upload", "telemetry", "analytics").any(name::contains) })
            check(type.declaredMethods.flatMap { it.parameterTypes.toList() }.none { it.name.startsWith("java.net.") })
        }
        check(NetworkSecurityConfigPolicy.exactAuthorities.none { it.contains("telemetry") || it.contains("analytics") })
    },
    Regression("BGOW-001.30 AC2 real four-key binding verifies detached ReaderAuth and DeviceSignature COSE", 13) {
        check(HolderReaderAlgorithm.entries.map(Enum<*>::name).toSet() == setOf("ES256"))
        check(HolderReaderKeyPurpose.entries.map(Enum<*>::name).toSet() == setOf("READER_AUTH_ONLY"))
        check(PoolEntryState.entries.map(Enum<*>::name).toSet() == canonPoolStates)
        check(ProximityPresentationClient.MINIMUM_RELEASE_MILLIS == canonMinimumReleaseMillis)
        check(ProximityPresentationClient.MAXIMUM_RELEASE_MILLIS == canonMaximumReleaseMillis)
        check(ProximityPresentationClient.MAXIMUM_ROUND_TRIP_MILLIS == canonMaximumRoundTripMillis)

        val reader = p256Pair()
        val readerChain = X509Certificates.issue(reader.public, SyntheticLeafOptions(SyntheticLeafPurpose.READER_AUTH))
        val transcript = "ISO_READER_AUTHENTICATION_BYTES_SESSION_TRANSCRIPT_AND_ITEMS_REQUEST".toByteArray()
        val readerAuthCose = CoseSign1.signDetached(reader.private, transcript)
        val binding = HolderReaderBinding(
            "rp-syn-age-check",
            "rp-syn-age-check-v1",
            "reader-leaf-v1",
            HolderReaderKeyPurpose.READER_AUTH_ONLY,
        )
        val verified = HolderReaderAuthVerifier.verify(
            binding,
            transcript,
            readerAuthCose,
            readerChain.leaf(),
            readerChain.root(),
        )
        check(verified.algorithm == HolderReaderAlgorithm.ES256)
        assertPsrFails { HolderReaderAuthVerifier.verify(binding, byteArrayOf(), readerAuthCose, readerChain.leaf(), readerChain.root()) }
        assertPsrFails { HolderReaderAuthVerifier.verify(binding, transcript, byteArrayOf(), readerChain.leaf(), readerChain.root()) }
        assertPsrFails {
            HolderReaderAuthVerifier.verify(binding, transcript + 1, readerAuthCose, readerChain.leaf(), readerChain.root())
        }
        val otherRoot = X509Certificates.issue(reader.public, SyntheticLeafOptions(SyntheticLeafPurpose.READER_AUTH)).root()
        assertPsrFails { HolderReaderAuthVerifier.verify(binding, transcript, readerAuthCose, readerChain.leaf(), otherRoot) }
        val longLeaf = X509Certificates.issue(
            reader.public,
            SyntheticLeafOptions(SyntheticLeafPurpose.READER_AUTH, validityDays = 31),
        )
        assertPsrFails { HolderReaderAuthVerifier.verify(binding, transcript, readerAuthCose, longLeaf.leaf(), longLeaf.root()) }

        val walletSession = p256Pair()
        val readerSession = p256Pair()
        val devicePair = p256Pair()
        val session = ProximitySessionBinding(
            walletSession.public,
            readerSession.public,
            readerChain.leaf(),
            devicePair.public,
        )
        check(session.walletSessionKeyJkt == rfc7638Oracle(walletSession))
        check(session.readerSessionKeyJkt == rfc7638Oracle(readerSession))
        check(session.credentialDeviceAuthKeyJkt == rfc7638Oracle(devicePair))
        check(session.readerAuthLeafSpkiSha256 == digestPsr(readerChain.leaf().publicKey.encoded))
        assertPsrFails {
            ProximitySessionBinding(walletSession.public, walletSession.public, readerChain.leaf(), devicePair.public)
        }
        assertPsrFails {
            ProximitySessionBinding(reader.public, readerSession.public, readerChain.leaf(), devicePair.public)
        }

        val deviceAuthentication = "DeviceAuthentication(SessionTranscript,DocType,DeviceNameSpaces)".toByteArray()
        val request = proximityRequest(session, binding, transcript, readerAuthCose, readerChain.root(), deviceAuthentication)
        val pool = psrPool()
        val client = ProximityPresentationClient()
        val deviceKey = DeviceAuthenticationKey.fromKeyPair(devicePair)
        val response = client.respond(
            request,
            disclosureCache(mapOf(canonAgeAttribute to BooleanDisclosureValue(true))),
            disclosureAuthorization(digestPsr("presentation-policy"), setOf(canonAgeAttribute), 1_001),
            pool,
            0,
            1_002,
            deviceKey,
        )
        check(response.documentType == canonAgeDocumentType)
        check(response.disclosedAttributes == setOf(canonAgeAttribute))
        check(response.deviceResponseStatus == 0 && response.finalSessionStatus == 20)
        check(CoseSign1.verifyDetached(devicePair.public, deviceAuthentication, response.deviceSignatureCoseSign1))
        val corruptDeviceSignature = response.deviceSignatureCoseSign1.copyOf().also { it[it.lastIndex] = (it.last() xor 1) }
        check(!CoseSign1.verifyDetached(devicePair.public, deviceAuthentication, corruptDeviceSignature))
        assertPsrFails { pool.reserve(0) }

        assertRejectedProximity(request.copy(detachedReaderAuthCoseSign1 = byteArrayOf()), deviceKey, "absent ReaderAuth")
        assertRejectedProximity(request.copy(transport = ProximityTransport.NFC), deviceKey, "transport downgrade")
        assertRejectedProximity(request.copy(roundTrips = 2), deviceKey, "second round trip")
        assertRejectedProximity(request.copy(requestedFinalSessionStatus = 10), deviceKey, "non-status20")
        assertRejectedProximity(request.copy(releaseMillis = 4_999), deviceKey, "early release")
        assertRejectedProximity(request.copy(roundTripMillis = 30_001), deviceKey, "late round trip")
        assertRejectedProximity(request, DeviceAuthenticationKey.generate(), "wrong DeviceAuth key")
        assertRejectedProximity(
            request,
            deviceKey,
            "non-Boolean age",
            disclosureCache(mapOf(canonAgeAttribute to TextDisclosureValue("true"))),
        )
    },
    Regression("BGOW-001.79 AC5 canon rejects duplicated requested_elements member", 5) {
        assertProximityCanonRejected(
            insertAfterCanonicalLine(
                ProximityCanon.canonicalDocumentLines(),
                "        intent_to_retain: false",
                listOf("    requested_elements:", "      family_name:", "        intent_to_retain: false"),
            ),
        )
    },
    Regression("BGOW-001.79 AC5 canon rejects age_over_18 key without colon", 5) {
        assertProximityCanonRejected(
            replaceCanonicalLine(ProximityCanon.canonicalDocumentLines(), "      age_over_18:", "      age_over_18"),
        )
    },
    Regression("BGOW-001.79 AC5 canon rejects duplicated proximity section header", 5) {
        assertProximityCanonRejected(
            insertAfterCanonicalLine(
                ProximityCanon.canonicalDocumentLines(),
                "  iso_18013_5_proximity:",
                listOf("  iso_18013_5_proximity:"),
            ),
        )
    },
    Regression("BGOW-001.79 AC5 canon rejects duplicated scalar member", 5) {
        assertProximityCanonRejected(
            insertAfterCanonicalLine(
                ProximityCanon.canonicalDocumentLines(),
                "    session_aead: AES_256_GCM_128_BIT_TAG",
                listOf("    session_aead: AES_256_GCM_128_BIT_TAG"),
            ),
        )
    },
    Regression("BGOW-001.79 AC5 canon rejects reordered requested_elements block", 5) {
        assertProximityCanonRejected(reorderRequestedElementsBeforeNamespace(ProximityCanon.canonicalDocumentLines()))
    },
    Regression("BGOW-001.79 AC5 canon rejects absent scalar member", 5) {
        assertProximityCanonRejected(
            removeCanonicalLine(ProximityCanon.canonicalDocumentLines(), "    session_aead: AES_256_GCM_128_BIT_TAG"),
        )
    },
    Regression("BGOW-001.79 AC5 canon rejects unexpected scalar whitespace", 5) {
        assertProximityCanonRejected(
            replaceCanonicalLine(
                ProximityCanon.canonicalDocumentLines(),
                "    session_aead: AES_256_GCM_128_BIT_TAG",
                "    session_aead:  AES_256_GCM_128_BIT_TAG",
            ),
        )
    },
    Regression("BGOW-001.79 AC1 wallet-owned QR null-handover ECDH HKDF AES-256-GCM session follows runtime canon", 13) {
        check(WalletOwnedMdocEngagement.DEVICE_ENGAGEMENT_VERSION == proximityCanon.engagementVersion)
        check(WalletOwnedMdocEngagement.CIPHER_SUITE == proximityCanon.cipherSuite)
        check(WalletOwnedMdocEngagement.HANDOVER == proximityCanon.handover)
        check(WalletOwnedMdocEngagement.TRANSPORT == proximityCanon.transport)
        check(EstablishedMdocSession.SESSION_KEY_BITS == proximityCanon.sessionKeyBits)
        check(EstablishedMdocSession.SESSION_KEY_BITS == proximityCanon.aeadKeyBits)
        check(EstablishedMdocSession.AUTHENTICATION_TAG_BITS == proximityCanon.tagBits)
        check(EstablishedMdocSession.COUNTERS_START_AT == proximityCanon.countersStartAt)
        check(EstablishedMdocSession.FINAL_SESSION_STATUS == proximityCanon.finalSessionStatus)
        check(ProximityPresentationClient.DEVICE_RESPONSE_STATUS == proximityCanon.deviceResponseStatus)
        check(DisclosureMinimizer.AGE_DOCUMENT_TYPE == proximityCanon.documentType)
        check(DisclosureMinimizer.AGE_DOCUMENT_TYPE == proximityCanon.namespace)
        check(DisclosureMinimizer.AGE_ATTRIBUTE == proximityCanon.attribute)
        check(!proximityCanon.intentToRetain)

        val engagement = WalletOwnedMdocEngagement.start()
        val secondEngagement = WalletOwnedMdocEngagement.start()
        check(engagement.qrUri.startsWith("mdoc:") &&
            Encoding.decodeBase64Url(engagement.qrUri.removePrefix("mdoc:"), "DeviceEngagement")
                .contentEquals(engagement.encodedDeviceEngagement))
        check(engagement.bleServiceUuid != secondEngagement.bleServiceUuid)
        check(!engagement.walletSessionPublicKey.encoded.contentEquals(secondEngagement.walletSessionPublicKey.encoded))
        val parsedEngagement = SessionCborReader(engagement.encodedDeviceEngagement).readComplete() as Map<*, *>
        check(parsedEngagement.keys == setOf(0L, 1L, 2L) && parsedEngagement[0L] == proximityCanon.engagementVersion)
        val security = parsedEngagement[1L] as List<*>
        check(security[0] == proximityCanon.cipherSuite.toLong() && security[1] is SessionCborTag &&
            (security[1] as SessionCborTag).tag == 24L)
        val retrieval = ((parsedEngagement[2L] as List<*>).single() as List<*>)
        val retrievalOptions = retrieval[2] as Map<*, *>
        check(retrieval[0] == 2L && retrieval[1] == 1L && retrievalOptions[0L] == true &&
            retrievalOptions[1L] == false)
        val uuidBytes = retrievalOptions[10L] as ByteArray
        val uuid = java.util.UUID.fromString(engagement.bleServiceUuid)
        check(uuidBytes.contentEquals(java.nio.ByteBuffer.allocate(16)
            .putLong(uuid.mostSignificantBits).putLong(uuid.leastSignificantBits).array()))

        val readerSession = p256Pair()
        engagement.establish(readerSession.public).use { channel ->
            val transcript = SessionCborReader(channel.sessionTranscript).readComplete() as List<*>
            check(transcript.size == 3 && transcript[0] is SessionCborTag && transcript[1] is SessionCborTag &&
                (transcript[0] as SessionCborTag).tag == 24L && (transcript[1] as SessionCborTag).tag == 24L &&
                transcript[2] === SessionCborNull)
            val shared = KeyAgreement.getInstance("ECDH").run {
                init(readerSession.private)
                doPhase(engagement.walletSessionPublicKey, true)
                generateSecret()
            }
            val salt = MessageDigest.getInstance("SHA-256").digest(
                byteArrayOf(0xd8.toByte(), 0x18) + CborEncoding.bytes(channel.sessionTranscript),
            )
            val skReader = proximityHkdf(shared, salt, "SKReader")
            val skDevice = proximityHkdf(shared, salt, "SKDevice")
            check(skReader.size * 8 == proximityCanon.sessionKeyBits && skDevice.size * 8 == proximityCanon.sessionKeyBits &&
                !skReader.contentEquals(skDevice))

            val requestBytes = CborEncoding.map(
                CborEncoding.text("docType") to CborEncoding.text(proximityCanon.documentType),
                CborEncoding.text("nameSpaces") to CborEncoding.map(
                    CborEncoding.text(proximityCanon.documentType) to CborEncoding.map(
                        CborEncoding.text(proximityCanon.attribute) to byteArrayOf(0xf4.toByte()),
                    ),
                ),
            )
            val encryptedRequest = channel.encryptReaderRequest(requestBytes)
            check(encryptedRequest.status == null &&
                proximityDecrypt(skReader, 0, encryptedRequest.ciphertextAndTag).contentEquals(requestBytes))
            val requestSessionData = SessionCborReader(encryptedRequest.encoded).readComplete() as Map<*, *>
            check(requestSessionData.keys == setOf("data") &&
                (requestSessionData["data"] as ByteArray).contentEquals(encryptedRequest.ciphertextAndTag))

            val responseBytes = CborEncoding.map(
                CborEncoding.text("status") to CborEncoding.integer(proximityCanon.deviceResponseStatus.toLong()),
                CborEncoding.text("docType") to CborEncoding.text(proximityCanon.documentType),
                CborEncoding.text(proximityCanon.attribute) to byteArrayOf(0xf5.toByte()),
            )
            val encryptedResponse = channel.encryptDeviceResponse(responseBytes)
            check(encryptedResponse.status == proximityCanon.finalSessionStatus &&
                proximityDecrypt(skDevice, 1, encryptedResponse.ciphertextAndTag).contentEquals(responseBytes))
            val responseSessionData = SessionCborReader(encryptedResponse.encoded).readComplete() as Map<*, *>
            check(responseSessionData.keys == setOf("data", "status") &&
                responseSessionData["status"] == proximityCanon.finalSessionStatus.toLong())
            assertPsrFails { channel.encryptReaderRequest(requestBytes) }
            assertPsrFails { channel.encryptDeviceResponse(responseBytes) }

            val readerAuth = p256Pair()
            val readerChain = X509Certificates.issue(readerAuth.public, SyntheticLeafOptions(SyntheticLeafPurpose.READER_AUTH))
            val deviceAuth = p256Pair()
            val four = ProximitySessionBinding(
                engagement.walletSessionPublicKey, readerSession.public, readerChain.leaf(), deviceAuth.public,
            )
            check(setOf(
                four.walletSessionKeyJkt, four.readerSessionKeyJkt,
                four.readerAuthLeafSpkiSha256, four.credentialDeviceAuthKeyJkt,
            ).size == 4)
            val namedForbidden = mapOf(
                "NFC" to ProximityTransport.NFC,
                "WIFI_AWARE" to ProximityTransport.WIFI_AWARE,
                "BLE_L2CAP" to ProximityTransport.BLE_L2CAP,
                "REVERSE_RETRIEVAL" to ProximityTransport.REVERSE_RETRIEVAL,
            )
            check(proximityCanon.forbiddenSurfaces.containsAll(namedForbidden.keys + "SERVER_RETRIEVAL" + "DEVICE_MAC"))
            val readerBinding = HolderReaderBinding(
                "rp-syn-age-check", "rp-syn-age-check-v1", "reader-leaf-v1", HolderReaderKeyPurpose.READER_AUTH_ONLY,
            )
            val readerAuthentication = channel.sessionTranscript
            val readerAuthenticationCose = CoseSign1.signDetached(readerAuth.private, readerAuthentication)
            val deviceAuthentication = "DeviceAuthentication(SessionTranscript,DocType,DeviceNameSpaces)".toByteArray()
            val prohibitedRequest = proximityRequest(
                four, readerBinding, readerAuthentication, readerAuthenticationCose, readerChain.root(), deviceAuthentication,
            )
            val deviceKey = DeviceAuthenticationKey.fromKeyPair(deviceAuth)
            namedForbidden.forEach { (name, transport) ->
                assertRejectedProximity(
                    prohibitedRequest.copy(transport = transport), deviceKey, name,
                    expectedReason = "proximity transport downgrade is prohibited",
                )
            }
            assertRejectedProximity(
                prohibitedRequest.copy(roundTrips = 2), deviceKey, "extra request",
                expectedReason = "proximity presentation permits one request and response",
            )
            assertRejectedProximity(
                prohibitedRequest.copy(requestedAttributes = setOf(proximityCanon.attribute, "family_name")),
                deviceKey, "extra element", expectedReason = "proximity request is not minimal",
            )
            assertRejectedProximity(
                prohibitedRequest.copy(intentToRetain = true), deviceKey, "intentToRetain true",
                expectedReason = "proximity retention intent is prohibited",
            )
            check(ProximityTransport.entries.none { it.name in setOf("SERVER_RETRIEVAL", "DEVICE_MAC") })
            check(listOf(WalletOwnedMdocEngagement::class.java, EstablishedMdocSession::class.java).flatMap {
                it.declaredMethods.toList() + it.declaredConstructors.toList()
            }.none { member -> listOf("nfc", "wifi", "l2cap", "serverretrieval", "reverse", "devicemac").any {
                it in member.toString().replace("_", "").lowercase()
            } })
        }
    },
    Regression("BGOW-001.30 AC3 real PAdES B-B has verified PDF ByteRange CMS attributes signature and certificate", 14) {
        check(SyntheticDeviceSigningClient.PADES_PROFILE == canonPadesProfile)
        check(SyntheticDeviceSigningClient.SIGNATURE_ALGORITHM == canonPadesAlgorithm)
        check(SyntheticDeviceSigningClient.CHALLENGE_TTL_SECONDS == canonSigningChallengeSeconds)
        check(SyntheticDeviceSigningClient.MAXIMUM_LEAF_VALIDITY_DAYS == canonMaximumLeafValidityDays)
        check(canonSigningChallengeBits == 256)
        check(TypedValidationResult.entries.map(Enum<*>::name).toSet() == canonValidationResults)

        val adapter = SyntheticOpaqueKeyAdapter(AdmissionProfile.SYNTHETIC)
        assertPsrFails { signingClient(KeyLaneManifest(false, listOf(KeyLane.SYNTHETIC_TEST), AdmissionProfile.SYNTHETIC), adapter) }
        assertPsrFails { signingClient(KeyLaneManifest(true, emptyList(), AdmissionProfile.SYNTHETIC), adapter) }
        assertPsrFails {
            signingClient(
                KeyLaneManifest(true, listOf(KeyLane.SYNTHETIC_TEST, KeyLane.PHYSICAL_ANDROID), AdmissionProfile.SYNTHETIC),
                adapter,
            )
        }
        assertPsrFails { SyntheticSigningChallenge(psrB64(1, 31), 1_000, 1_300) }
        assertPsrFails { SyntheticSigningChallenge(psrB64(1, 32), 1_000, 1_301) }

        val client = signingClient(
            KeyLaneManifest(true, listOf(KeyLane.SYNTHETIC_TEST), AdmissionProfile.SYNTHETIC),
            adapter,
            Clock.fixed(claimedSigningTime, ZoneOffset.UTC),
        )
        val csr = "synthetic-pkcs10-csr-der".toByteArray()
        val requestId = psrB64(20, 16)
        val runId = psrB64(21, 16)
        val challenge = SyntheticSigningChallenge(psrB64(22, 32), 1_000, 1_300)
        val stage = client.stage("document-signing-key", csr, requestId, runId, challenge, 1_001)
        val proof = client.challengeProof().toString(StandardCharsets.US_ASCII).split('.')
        check(proof.size == 3)
        val expectedHeader = "{\"alg\":\"ES256\",\"kid\":\"${Encoding.base64Url(Encoding.sha256(client.publicKeySpki()))}\",\"typ\":\"$canonChallengeProofType\"}"
        val expectedPayload = "{\"certificate_challenge\":\"${challenge.value}\",\"csr_sha256\":\"${digestPsr(csr)}\",\"domain\":\"$canonChallengeProofDomain\",\"profile_id\":\"synthetic-device-signing-v1\",\"request_id\":\"$requestId\",\"run_id\":\"$runId\"}"
        check(Encoding.decodeBase64Url(proof[0], "challenge header").toString(StandardCharsets.UTF_8) == expectedHeader)
        check(Encoding.decodeBase64Url(proof[1], "challenge payload").toString(StandardCharsets.UTF_8) == expectedPayload)
        check(Encoding.decodeBase64Url(proof[2], "challenge signature").size == 64)
        check(Signature.getInstance("SHA256withECDSAinP1363Format").run {
            initVerify(readerPublicKey(client.publicKeySpki()))
            update((proof[0] + "." + proof[1]).toByteArray(StandardCharsets.US_ASCII))
            verify(Encoding.decodeBase64Url(proof[2], "challenge signature"))
        })

        fun chain(
            options: SyntheticLeafOptions = SyntheticLeafOptions(SyntheticLeafPurpose.DOCUMENT_SIGNING),
            issuedAt: Instant = claimedSigningTime,
        ) = X509Certificates.issue(readerPublicKey(client.publicKeySpki()), options, issuedAt = issuedAt)
        assertPsrFails { client.acceptCertificate(X509Certificates.issue(p256Pair().public, SyntheticLeafOptions(SyntheticLeafPurpose.DOCUMENT_SIGNING), issuedAt = claimedSigningTime)) }
        assertPsrFails { client.acceptCertificate(chain(SyntheticLeafOptions(SyntheticLeafPurpose.DOCUMENT_SIGNING, emptySubject = false))) }
        assertPsrFails { client.acceptCertificate(chain(SyntheticLeafOptions(SyntheticLeafPurpose.DOCUMENT_SIGNING, serialOctets = 15))) }
        assertPsrFails { client.acceptCertificate(chain(SyntheticLeafOptions(SyntheticLeafPurpose.DOCUMENT_SIGNING, digitalSignatureOnly = false))) }
        assertPsrFails { client.acceptCertificate(chain(SyntheticLeafOptions(SyntheticLeafPurpose.DOCUMENT_SIGNING, includeQcStatements = true))) }
        assertPsrFails { client.acceptCertificate(chain(SyntheticLeafOptions(SyntheticLeafPurpose.DOCUMENT_SIGNING, validityDays = 31))) }
        // Injected clock enforcement: expired and not-yet-valid certificates relative to clock.instant() are rejected.
        assertPsrFails { client.acceptCertificate(chain(issuedAt = claimedSigningTime.minusSeconds(31L * 24 * 60 * 60))) }
        assertPsrFails { client.acceptCertificate(chain(issuedAt = claimedSigningTime.plusSeconds(3_600))) }
        val signingChain = chain()
        client.acceptCertificate(signingChain)

        val adapterMethods = SecureKeyAdapter::class.java.methods.map { it.name.lowercase() }.toSet()
        check(adapterMethods.none { "export" in it || "private" in it })
        check(OpaqueKeyHandle::class.java.declaredMethods.map { it.name.lowercase() }.none { "export" in it || "private" in it })
        val freshAuthorization = adapter.freshAuthorization(stage.handle, "SIGN", 2)
        val signed = client.signPdf(stage.handle, freshAuthorization, minimalPdf())
        val signedText = signed.toString(StandardCharsets.ISO_8859_1)
        check("/AcroForm 3 0 R" in signedText)
        check("/Subtype /Widget /FT /Sig" in signedText)
        check("/Root 1 0 R /Prev " in signedText)
        val parsed = inspectPades(signed, claimedSigningTime)
        check(parsed.claimedSigningTime == claimedSigningTime)
        check(parsed.embeddedLeaf.encoded.contentEquals(signingChain.leafDer))
        check(parsed.embeddedLeaf.publicKey.encoded.contentEquals(client.publicKeySpki()))
        check(parsed.embeddedLeaf.keyUsage?.let { it.isNotEmpty() && it[0] && it.drop(1).none { bit -> bit } } == true)
        check(parsed.embeddedLeaf.getExtensionValue(X509Certificates.QC_STATEMENTS_OID) == null)
        check(parsed.signedAttributeOids == setOf(
            "1.2.840.113549.1.9.3",
            "1.2.840.113549.1.9.4",
            "1.2.840.113549.1.9.16.2.47",
        ))
        assertPsrFails { inspectPades(omitPadesClaimedSigningTime(signed), claimedSigningTime) }
        assertPsrFails { inspectPades(alterPadesClaimedSigningTime(signed), claimedSigningTime) }
        assertPsrFails { inspectPades(corruptPadesSignature(signed), claimedSigningTime) }
        assertPsrFails { inspectPades(corruptPadesByteRange(signed), claimedSigningTime) }
        assertPsrFails { inspectPades(corruptPadesMessageDigest(signed), claimedSigningTime) }
        val artifactText = signed.toString(StandardCharsets.ISO_8859_1).lowercase()
        setOf("timestamp", "/dss", "qes", "qcstatements", "qcp-n", "legal-effect").forEach {
            check(it !in artifactText) { "forbidden signing claim/structure exists: $it" }
        }
        assertPsrFails { adapter.sign(stage.handle, freshAuthorization, "reuse".toByteArray()) }
        setOf(TypedValidationResult.INVALID, TypedValidationResult.INDETERMINATE, TypedValidationResult.INVALID_REVOKED).forEach {
            assertPsrFails { client.finalize(it) }
        }
        check(client.finalize(TypedValidationResult.VALID).validation == TypedValidationResult.VALID)
    },
    Regression("BGOW-001.30 AC4 canon-read transport and rights vocabularies remain separate and truthful", 15) {
        val canonTransportStates = readTransportStatesFromCanon()
        val canonRightsDispositions = readRightsDispositionsFromCanon()
        check(HandoffTransportState.entries.map(Enum<*>::name).toSet() == canonTransportStates)
        check(RightsRequestDisposition.entries.map { it.wireValue }.toSet() == canonRightsDispositions)
        check(HandoffChannel.entries.map(Enum<*>::name).toSet() == setOf("SELF_CARE", "SUPPORT", "CONTROLLER_RIGHTS"))
        check(HandoffPurpose.entries.map(Enum<*>::name).toSet() ==
            setOf("LOST_UNIT_RECOVERY", "TECHNICAL_SUPPORT", "CONTROLLER_RIGHTS_ACTION"))
        check(HandoffTransportState.HANDED_OFF != HandoffTransportState.RECEIVED)

        val policy = PurposeBoundHandoffPolicy()
        val selfCare = handoffRequest(HandoffChannel.SELF_CARE, 1)
        val support = handoffRequest(HandoffChannel.SUPPORT, 2)
        val rights = handoffRequest(HandoffChannel.CONTROLLER_RIGHTS, 3)
        val selfCareQueued = policy.admit(selfCare)
        val supportQueued = policy.admit(support)
        val rightsQueued = policy.admit(rights)
        check(listOf(selfCareQueued, supportQueued, rightsQueued).all { it.transportState == HandoffTransportState.QUEUED })
        val selfCareHandedOff = policy.advanceTransport(selfCareQueued, HandoffTransportState.HANDED_OFF)
        check(policy.advanceTransport(selfCareHandedOff, HandoffTransportState.RECEIVED).transportState == HandoffTransportState.RECEIVED)
        check(policy.advanceTransport(supportQueued, HandoffTransportState.FAILED_RETRYABLE).transportState ==
            HandoffTransportState.FAILED_RETRYABLE)
        val rightsHandedOff = policy.advanceTransport(rightsQueued, HandoffTransportState.HANDED_OFF)
        val acceptedRights = policy.advanceRights(policy.beginRights(rightsHandedOff), RightsRequestDisposition.ACCEPTED)
        val pendingRights = policy.advanceRights(acceptedRights, RightsRequestDisposition.PROCESSOR_PENDING)
        check(policy.advanceRights(pendingRights, RightsRequestDisposition.COMPLETED).disposition == RightsRequestDisposition.COMPLETED)
        assertPsrFails { policy.advanceTransport(selfCareHandedOff, HandoffTransportState.DELETED) }
        assertPsrFails { policy.admit(selfCare) }
        assertPsrFails { policy.admit(selfCare.copy(purpose = HandoffPurpose.TECHNICAL_SUPPORT, oneTimeReference = psrB64(4, 16))) }
        assertPsrFails { policy.admit(selfCare.copy(authority = "support.bg-open-wallet.test", oneTimeReference = psrB64(5, 16))) }
        assertPsrFails { policy.admit(selfCare.copy(selectedScope = setOf("unit_reference", "history"), oneTimeReference = psrB64(6, 16))) }

        listOf(PurposeBoundHandoffReceipt::class.java, RightsRequestReceipt::class.java).flatMap { it.declaredFields.toList() }
            .forEach { field ->
                check(field.type != ByteArray::class.java)
                check("payload" !in field.name.lowercase() && "returneddata" !in field.name.lowercase())
            }
        val source = appFile("src/main/kotlin/bg/openwallet/androidwallet/RightsHandoff.kt").readText()
        setOf("CentralHistory", "ReturnedDataCache", "KeyRestore", "Migration", "SimultaneousUnit").forEach { forbidden ->
            check(forbidden !in source) { "forbidden rights surface exists: $forbidden" }
        }
    },
    Regression("Round 4 X.509 constraint, critical-extension and purpose isolation for ReaderAuth and PAdES leaves", 14) {
        val now = Instant.now().minusSeconds(60)
        fun x509Name(cn: String): ByteArray = DerEncoding.sequence(
            DerEncoding.set(DerEncoding.sequence(DerEncoding.oid("2.5.4.3"), DerEncoding.utf8(cn))),
        )
        fun x509Ext(oid: String, critical: Boolean, value: ByteArray): ByteArray = DerEncoding.sequence(
            *buildList {
                add(DerEncoding.oid(oid))
                if (critical) add(DerEncoding.boolean(true))
                add(DerEncoding.octetString(value))
            }.toTypedArray(),
        )
        fun signCert(
            subjectKey: java.security.PublicKey,
            issuerCn: String,
            subjectCn: String,
            issuerPrivate: java.security.PrivateKey,
            extensions: List<ByteArray>,
            days: Long = 10,
        ): ByteArray {
            val serial = BigInteger(1, ByteArray(16) { (it + 11).toByte() }.also { it[0] = 0x11 })
            val tbs = DerEncoding.sequence(
                DerEncoding.context(0, DerEncoding.integer(BigInteger.valueOf(2))),
                DerEncoding.integer(serial),
                DerEncoding.sequence(DerEncoding.oid(X509Certificates.ECDSA_SHA256_OID)),
                x509Name(issuerCn),
                DerEncoding.sequence(DerEncoding.utcTime(now), DerEncoding.utcTime(now.plusSeconds(days * 86_400L))),
                x509Name(subjectCn),
                subjectKey.encoded,
                DerEncoding.context(3, DerEncoding.sequence(*extensions.toTypedArray())),
            )
            val signature = Signature.getInstance("SHA256withECDSA").run {
                initSign(issuerPrivate)
                update(tbs)
                sign()
            }
            return DerEncoding.sequence(
                tbs,
                DerEncoding.sequence(DerEncoding.oid(X509Certificates.ECDSA_SHA256_OID)),
                DerEncoding.bitString(signature, 0),
            )
        }
        val bcFalse = x509Ext("2.5.29.19", true, DerEncoding.sequence())
        val bcTrue = x509Ext("2.5.29.19", true, DerEncoding.sequence(DerEncoding.boolean(true)))
        val kuDigSig = x509Ext("2.5.29.15", true, DerEncoding.bitString(byteArrayOf(0x80.toByte()), 7))
        val kuCertSign = x509Ext("2.5.29.15", true, DerEncoding.bitString(byteArrayOf(0x04), 2))
        val ekuReader = x509Ext("2.5.29.37", false, DerEncoding.sequence(DerEncoding.oid(X509Certificates.READER_AUTH_EKU_OID)))
        val unknownCrit = x509Ext("1.3.6.1.4.1.99999.1.1", true, DerEncoding.sequence())

        // 1. ReaderAuth rejections: CA-flagged leaf, unknown critical extension, QCStatements leaf, root without keyCertSign.
        val readerCa = p256Pair()
        val readerLeafKey = p256Pair()
        val goodReaderRoot = signCert(readerCa.public, "rp-access-ca-v1", "rp-access-ca-v1", readerCa.private, listOf(bcTrue, kuCertSign), 31)
        val noKeyCertSignReaderRoot = signCert(readerCa.public, "rp-access-ca-v1", "rp-access-ca-v1", readerCa.private, listOf(bcTrue, kuDigSig), 31)
        val caReaderLeaf = signCert(readerLeafKey.public, "rp-access-ca-v1", "Reader", readerCa.private, listOf(bcTrue, kuDigSig, ekuReader))
        val critReaderLeaf = signCert(readerLeafKey.public, "rp-access-ca-v1", "Reader", readerCa.private, listOf(bcFalse, kuDigSig, ekuReader, unknownCrit))
        val qcReaderChain = X509Certificates.issue(readerLeafKey.public, SyntheticLeafOptions(SyntheticLeafPurpose.READER_AUTH, includeQcStatements = true))
        val goodReaderLeaf = signCert(readerLeafKey.public, "rp-access-ca-v1", "Reader", readerCa.private, listOf(bcFalse, kuDigSig, ekuReader))
        val readerAuthPayload = "reader-auth-payload".toByteArray()
        val readerSig = CoseSign1.signDetached(readerLeafKey.private, readerAuthPayload)
        val readerBinding = HolderReaderBinding("rp-syn-age-check", "rp-syn-age-check-v1", "reader-leaf-v1", HolderReaderKeyPurpose.READER_AUTH_ONLY)
        fun checkReaderRejected(leafDer: ByteArray, rootDer: ByteArray) {
            assertPsrFails {
                HolderReaderAuthVerifier.verify(
                    readerBinding,
                    readerAuthPayload,
                    readerSig,
                    X509Certificates.parse(leafDer),
                    X509Certificates.parse(rootDer),
                )
            }
        }
        checkReaderRejected(caReaderLeaf, goodReaderRoot)
        checkReaderRejected(critReaderLeaf, goodReaderRoot)
        checkReaderRejected(qcReaderChain.leafDer, qcReaderChain.rootDer)
        checkReaderRejected(goodReaderLeaf, noKeyCertSignReaderRoot)

        // 2. PAdES synthetic signing rejections: CA-flagged leaf, unknown critical extension, ReaderAuth EKU leaf, root without keyCertSign.
        val signCa = p256Pair()
        val goodSignRoot = signCert(signCa.public, "synthetic-signing-ca-v1", "synthetic-signing-ca-v1", signCa.private, listOf(bcTrue, kuCertSign), 31)
        val noKeyCertSignRoot = signCert(signCa.public, "synthetic-signing-ca-v1", "synthetic-signing-ca-v1", signCa.private, listOf(bcTrue, kuDigSig), 31)
        fun checkSigningRejected(leafExtensions: List<ByteArray>, rootDer: ByteArray) {
            val adapter = SyntheticOpaqueKeyAdapter(AdmissionProfile.SYNTHETIC)
            val client = signingClient(
                KeyLaneManifest(true, listOf(KeyLane.SYNTHETIC_TEST), AdmissionProfile.SYNTHETIC),
                adapter,
                Clock.fixed(now.plusSeconds(120), ZoneOffset.UTC),
            )
            client.stage(
                "r4-sign-key",
                "synthetic-pkcs10-csr-der".toByteArray(),
                psrB64(70, 16),
                psrB64(71, 16),
                SyntheticSigningChallenge(psrB64(72, 32), 1_000, 1_300),
                1_001,
            )
            val leafPub = readerPublicKey(client.publicKeySpki())
            val leafDer = signCert(leafPub, "synthetic-signing-ca-v1", "Synthetic Test Signer No Identity", signCa.private, leafExtensions)
            assertPsrFails { client.acceptCertificate(SyntheticCertificateChain(leafDer, rootDer)) }
        }
        checkSigningRejected(listOf(bcTrue, kuDigSig), goodSignRoot)
        checkSigningRejected(listOf(bcFalse, kuDigSig, unknownCrit), goodSignRoot)
        checkSigningRejected(listOf(bcFalse, kuDigSig, ekuReader), goodSignRoot)
        checkSigningRejected(listOf(bcFalse, kuDigSig), noKeyCertSignRoot)
    },
    Regression("F-02 PAdES incremental PDF trailer emits /Root /AcroForm /Annots /Widget and validates against injected Clock", 14) {
        val fixedTime = Instant.parse("2030-05-01T12:00:00Z")
        val adapter = SyntheticOpaqueKeyAdapter(AdmissionProfile.SYNTHETIC)
        val client = signingClient(
            KeyLaneManifest(true, listOf(KeyLane.SYNTHETIC_TEST), AdmissionProfile.SYNTHETIC),
            adapter,
            Clock.fixed(fixedTime, ZoneOffset.UTC),
        )
        val stage = client.stage(
            "pades-f02-key",
            "synthetic-pkcs10-csr-der".toByteArray(),
            psrB64(81, 16),
            psrB64(82, 16),
            SyntheticSigningChallenge(psrB64(83, 32), 1_000, 1_300),
            1_001,
        )
        val pub = readerPublicKey(client.publicKeySpki())
        val expiredAtFixedClock = X509Certificates.issue(
            pub,
            SyntheticLeafOptions(SyntheticLeafPurpose.DOCUMENT_SIGNING, validityDays = 10),
            issuedAt = fixedTime.minusSeconds(15L * 86_400),
        )
        assertPsrFails { client.acceptCertificate(expiredAtFixedClock) }

        val validAtFixedClock = X509Certificates.issue(
            pub,
            SyntheticLeafOptions(SyntheticLeafPurpose.DOCUMENT_SIGNING, validityDays = 10),
            issuedAt = fixedTime,
        )
        client.acceptCertificate(validAtFixedClock)

        val pagedPdf = run {
            val header = "%PDF-1.7\n"
            val objects = listOf(
                "<< /Type /Catalog /Pages 2 0 R >>",
                "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] >>",
            )
            buildString {
                append(header)
                val offsets = objects.mapIndexed { idx, body ->
                    length.also { append("${idx + 1} 0 obj\n$body\nendobj\n") }
                }
                val xref = length
                append("xref\n0 ${objects.size + 1}\n0000000000 65535 f \n")
                offsets.forEach { append(it.toString().padStart(10, '0')).append(" 00000 n \n") }
                append("trailer\n<< /Size ${objects.size + 1} /Root 1 0 R >>\nstartxref\n$xref\n%%EOF\n")
            }.toByteArray(StandardCharsets.US_ASCII)
        }
        val signed = client.signPdf(stage.handle, adapter.freshAuthorization(stage.handle, "SIGN", 2), pagedPdf)
        val text = signed.toString(StandardCharsets.ISO_8859_1)
        check("/AcroForm 4 0 R >>" in text)
        check("/Annots [5 0 R] >>" in text)
        check("/Fields [5 0 R] /SigFlags 3 >>" in text)
        check("/Subtype /Widget /FT /Sig /T (WalletSignature) /F 4 /Rect [0 0 0 0] /V 6 0 R /P 3 0 R >>" in text)
        check("/Size 7 /Root 1 0 R /Prev " in text)
        val parsed = inspectPades(signed, fixedTime)
        check(parsed.claimedSigningTime == fixedTime)
    },
)

private fun disclosureCache(attributes: Map<String, DisclosureValue>): LocalDisclosureCache {
    val policyDigest = digestPsr("presentation-policy")
    return LocalDisclosureCache(
        PidPairActivationReceipt(
            psrB64(10, 16), psrB64(11, 16), digestPsr("mdoc"), digestPsr("sd-jwt"),
            psrB64(12, 32), psrB64(13, 32), digestPsr("pair"), digestPsr("receipt"),
            activatedAt = 1_000, expiresAt = 2_000, gateLiftCount = 1,
        ),
        policyDigest,
        attributes,
    )
}

private fun disclosureAuthorization(policyDigest: String, attributes: Set<String>, issuedAt: Long) = DisclosureAuthorization(
    psrB64((issuedAt % 200).toInt(), 16), policyDigest, attributes, issuedAt, issuedAt + 100, userSelected = true,
)

private fun p256Pair(): KeyPair = KeyPairGenerator.getInstance("EC").run {
    initialize(ECGenParameterSpec("secp256r1"))
    generateKeyPair()
}

private fun rfc7638Oracle(pair: KeyPair): String {
    val publicKey = pair.public as java.security.interfaces.ECPublicKey
    fun coordinate(value: BigInteger): String {
        val raw = value.toByteArray()
        val unsigned = if (raw.size == 33 && raw[0] == 0.toByte()) raw.copyOfRange(1, raw.size) else raw
        return Encoding.base64Url(ByteArray(32 - unsigned.size) + unsigned)
    }
    val jwk = "{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"${coordinate(publicKey.w.affineX)}\",\"y\":\"${coordinate(publicKey.w.affineY)}\"}"
    return Encoding.base64Url(Encoding.sha256(jwk.toByteArray(StandardCharsets.US_ASCII)))
}

private fun readerPublicKey(spki: ByteArray) = java.security.KeyFactory.getInstance("EC")
    .generatePublic(java.security.spec.X509EncodedKeySpec(spki))

private fun proximityRequest(
    session: ProximitySessionBinding,
    binding: HolderReaderBinding,
    transcript: ByteArray,
    readerAuthCose: ByteArray,
    root: X509Certificate,
    deviceAuthentication: ByteArray,
) = ProximityPresentationRequest(
    session, binding, transcript, readerAuthCose, root, deviceAuthentication,
    transport = ProximityTransport.QR_BLE_GATT,
    documentType = canonAgeDocumentType,
    namespace = canonAgeDocumentType,
    requestedAttributes = setOf(canonAgeAttribute),
    intentToRetain = false,
    roundTrips = 1,
    roundTripMillis = canonMaximumRoundTripMillis,
    releaseMillis = canonMinimumReleaseMillis,
    requestedDeviceResponseStatus = 0,
    requestedFinalSessionStatus = 20,
)

private fun assertRejectedProximity(
    request: ProximityPresentationRequest,
    deviceKey: DeviceAuthenticationKey,
    label: String,
    cache: LocalDisclosureCache = disclosureCache(mapOf(canonAgeAttribute to BooleanDisclosureValue(true))),
    expectedReason: String? = null,
) {
    val failure = runCatching {
        ProximityPresentationClient().respond(
            request,
            cache,
            disclosureAuthorization(cache.signedPolicyDigest, setOf(canonAgeAttribute), 1_001),
            psrPool(),
            0,
            1_002,
            deviceKey,
        )
    }.exceptionOrNull()
    check(failure is IllegalArgumentException || failure is IllegalStateException) { "$label was not rejected" }
    if (expectedReason != null) check(failure.message == expectedReason) {
        "$label reached ${failure.message} instead of $expectedReason"
    }
}

private fun assertProximityCanonRejected(lines: List<String>) {
    check(runCatching { ProximityCanon.parse(lines) }.isFailure) { "non-canonical proximity document was accepted" }
}

private fun replaceCanonicalLine(lines: List<String>, original: String, replacement: String): List<String> {
    val matches = lines.indices.filter { lines[it] == original }
    check(matches.size == 1) { "canon mutation source line is absent or repeated: $original" }
    return lines.toMutableList().also { it[matches.single()] = replacement }
}

private fun removeCanonicalLine(lines: List<String>, original: String): List<String> {
    val matches = lines.indices.filter { lines[it] == original }
    check(matches.size == 1) { "canon mutation source line is absent or repeated: $original" }
    return lines.toMutableList().also { it.removeAt(matches.single()) }
}

private fun insertAfterCanonicalLine(lines: List<String>, anchor: String, inserted: List<String>): List<String> {
    val matches = lines.indices.filter { lines[it] == anchor }
    check(matches.size == 1) { "canon mutation anchor is absent or repeated: $anchor" }
    return lines.toMutableList().also { it.addAll(matches.single() + 1, inserted) }
}

private fun reorderRequestedElementsBeforeNamespace(lines: List<String>): List<String> {
    val requested = lines.indexOf("    requested_elements:")
    check(requested >= 0 && lines.getOrNull(requested + 1) == "      age_over_18:" &&
        lines.getOrNull(requested + 2) == "        intent_to_retain: false")
    val result = lines.toMutableList()
    val block = result.subList(requested, requested + 3).toList()
    repeat(3) { result.removeAt(requested) }
    val namespace = result.indexOf("    requested_namespace: eu.europa.ec.av.1")
    check(namespace >= 0)
    result.addAll(namespace, block)
    return result
}

private data class ProximityCanon(
    val engagementVersion: String,
    val cipherSuite: Int,
    val handover: String,
    val transport: String,
    val sessionKeyBits: Int,
    val aeadKeyBits: Int,
    val tagBits: Int,
    val countersStartAt: Int,
    val finalSessionStatus: Int,
    val deviceResponseStatus: Int,
    val documentType: String,
    val namespace: String,
    val attribute: String,
    val intentToRetain: Boolean,
    val forbiddenSurfaces: Set<String>,
) {
    companion object {
        private val expectedMemberOrder = listOf(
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
        )
        private val quotedMembers = setOf("device_request_version", "device_engagement_version")
        private val scalarLine = Regex("^    ([a-z][a-z0-9_]*): (\\\"[A-Za-z0-9_.-]+\\\"|[A-Za-z0-9_.-]+)$")
        private val elementLine = Regex("^      ([a-z][a-z0-9_]*):$")
        private val intentLine = Regex("^        intent_to_retain: (true|false)$")

        fun load(): ProximityCanon = parse(canonicalDocumentLines())

        fun canonicalDocumentLines(): List<String> {
            val override = System.getenv("BGOW_PROXIMITY_CANON")?.let(Path::of)
            var cursor = Path.of("").toAbsolutePath().normalize()
            var found: Path? = override?.takeIf { Files.isRegularFile(it) }
            while (found == null) {
                val candidate = cursor.resolve("baseline/test-profiles/onboarding-synthetic-v1.yaml")
                if (Files.isRegularFile(candidate)) found = candidate
                val parent = cursor.parent ?: break
                cursor = parent
            }
            if (found == null) {
                found = Path.of("/workspace/baseline/test-profiles/onboarding-synthetic-v1.yaml")
                    .takeIf { Files.isRegularFile(it) }
            }
            return Files.readAllLines(requireNotNull(found) { "canonical proximity profile is absent" })
        }

        fun parse(lines: List<String>): ProximityCanon {
            val starts = lines.indices.filter { lines[it] == "  iso_18013_5_proximity:" }
            require(starts.size == 1) { "canonical proximity section absent or repeated" }
            val start = starts.single()
            val nextSection = ((start + 1) until lines.size).firstOrNull { index ->
                lines[index].isNotBlank() && lines[index].takeWhile { it == ' ' }.length <= 2
            } ?: error("canonical mdoc_issuer_auth section is absent")
            require(lines[nextSection] == "mdoc_issuer_auth:" && nextSection > start + 2 &&
                lines[nextSection - 1].isEmpty() && lines[nextSection - 2].isNotEmpty()) {
                "canonical proximity section boundary is malformed"
            }
            val section = lines.subList(start + 1, nextSection - 1)
            val members = mutableListOf<String>()
            val scalars = linkedMapOf<String, String>()
            var attribute: String? = null
            var intentToRetain: Boolean? = null
            var index = 0
            while (index < section.size) {
                val line = section[index]
                if (line == "    requested_elements:") {
                    require(members.addUnique("requested_elements")) {
                        "canonical proximity member repeated: requested_elements"
                    }
                    require(index + 2 < section.size) { "canonical requested_elements block is incomplete" }
                    val element = elementLine.matchEntire(section[index + 1])
                        ?: error("canonical requested element key is malformed")
                    val intent = intentLine.matchEntire(section[index + 2])
                        ?: error("canonical intent_to_retain member is malformed")
                    attribute = element.groupValues[1]
                    intentToRetain = intent.groupValues[1] == "true"
                    index += 3
                    continue
                }
                val match = scalarLine.matchEntire(line)
                    ?: error("canonical proximity member grammar is malformed: $line")
                val key = match.groupValues[1]
                require(members.addUnique(key)) { "canonical proximity member repeated: $key" }
                val encoded = match.groupValues[2]
                require((key in quotedMembers) == encoded.startsWith('"')) {
                    "canonical proximity scalar quoting is malformed: $key"
                }
                scalars[key] = if (encoded.startsWith('"')) encoded.substring(1, encoded.length - 1) else encoded
                index++
            }
            require(members == expectedMemberOrder) { "canonical proximity members are absent, unexpected, or reordered" }
            fun scalar(key: String): String {
                return requireNotNull(scalars[key]) { "canonical proximity scalar is absent: $key" }
            }
            val aead = Regex("AES_(\\d+)_GCM_(\\d+)_BIT_TAG").matchEntire(scalar("session_aead"))
                ?: error("canonical proximity AEAD is unsupported")
            val keyBits = Regex("ECDH_P256_HKDF_SHA256_(\\d+)_BIT_SKDEVICE_SKREADER")
                .matchEntire(scalar("session_keys"))
                ?.groupValues?.get(1)?.toInt() ?: error("canonical proximity session-key rule is unsupported")
            require(scalar("flow") == "DEVICE_RETRIEVAL_FORWARD_ENGAGEMENT")
            require(scalar("engagement") == "QR_MDOC_URI_BASE64URL_NO_PADDING")
            require(scalar("engagement_owner") == "MDOC_WALLET")
            require(scalar("qr_direction") == "WALLET_DISPLAYS_READER_SCANS")
            require(scalar("ble_advertiser") == "MDOC_WALLET")
            require(scalar("ble_connection_initiator") == "MDOC_READER")
            require(scalar("wallet_ble_role") == "PERIPHERAL_SERVER")
            require(scalar("reader_ble_role") == "CENTRAL_CLIENT")
            val forbidden = linkedSetOf<String>()
            if (scalar("server_retrieval") == "PROHIBITED") forbidden += "SERVER_RETRIEVAL"
            if (scalar("nfc_engagement") == "DISABLED" && scalar("nfc_retrieval") == "DISABLED") forbidden += "NFC"
            if (scalar("wifi_aware") == "DISABLED") forbidden += "WIFI_AWARE"
            if (scalar("ble_l2cap") == "DISABLED") forbidden += "BLE_L2CAP"
            if (scalar("reverse_engagement") == "DISABLED") forbidden += "REVERSE_RETRIEVAL"
            if (scalar("device_authentication") == "DEVICE_SIGNATURE_ES256_ONLY") forbidden += "DEVICE_MAC"
            return ProximityCanon(
                scalar("device_engagement_version"), scalar("cipher_suite").toInt(), scalar("handover"),
                scalar("transport"), keyBits, aead.groupValues[1].toInt(), aead.groupValues[2].toInt(),
                scalar("counters_start_at").toInt(),
                scalar("final_session_data_status").toInt(), scalar("device_response_status").toInt(),
                scalar("requested_doc_type"), scalar("requested_namespace"),
                requireNotNull(attribute), requireNotNull(intentToRetain), forbidden,
            )
        }

        private fun MutableList<String>.addUnique(member: String): Boolean =
            member !in this && add(member)
    }
}

private data class SessionCborTag(val tag: Long, val value: Any)
private object SessionCborNull

private class SessionCborReader(private val bytes: ByteArray) {
    private var offset = 0
    fun readComplete(): Any = read().also { check(offset == bytes.size) { "trailing CBOR" } }
    private fun read(): Any {
        val first = byte()
        val major = first ushr 5
        val additional = first and 31
        if (major == 7) return when (additional) {
            20 -> false
            21 -> true
            22 -> SessionCborNull
            else -> error("unsupported CBOR simple value")
        }
        val value = length(additional)
        return when (major) {
            0 -> value
            1 -> -1L - value
            2 -> take(value.toInt())
            3 -> take(value.toInt()).toString(StandardCharsets.UTF_8)
            4 -> List(value.toInt()) { read() }
            5 -> LinkedHashMap<Any, Any>().apply { repeat(value.toInt()) { put(read(), read()) } }
            6 -> SessionCborTag(value, read())
            else -> error("unsupported CBOR major type")
        }
    }
    private fun length(additional: Int): Long = when (additional) {
        in 0..23 -> additional.toLong()
        24 -> byte().toLong()
        25 -> (byte().toLong() shl 8) or byte().toLong()
        26 -> (byte().toLong() shl 24) or (byte().toLong() shl 16) or (byte().toLong() shl 8) or byte().toLong()
        else -> error("unsupported CBOR length")
    }
    private fun take(count: Int): ByteArray {
        check(count >= 0 && offset + count <= bytes.size) { "truncated CBOR" }
        return bytes.copyOfRange(offset, offset + count).also { offset += count }
    }
    private fun byte(): Int {
        check(offset < bytes.size) { "truncated CBOR" }
        return bytes[offset++].toInt() and 0xff
    }
}

private fun proximityHkdf(inputKey: ByteArray, salt: ByteArray, info: String): ByteArray {
    val extract = Mac.getInstance("HmacSHA256").run {
        init(SecretKeySpec(salt, "HmacSHA256"))
        doFinal(inputKey)
    }
    return Mac.getInstance("HmacSHA256").run {
        init(SecretKeySpec(extract, "HmacSHA256"))
        doFinal(info.toByteArray(StandardCharsets.US_ASCII) + byteArrayOf(1))
    }
}

private fun proximityDecrypt(key: ByteArray, direction: Int, sealed: ByteArray): ByteArray {
    val nonce = ByteBuffer.allocate(12).putInt(0).putInt(direction).putInt(1).array()
    return Cipher.getInstance("AES/GCM/NoPadding").run {
        init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
        doFinal(sealed)
    }
}

private fun psrPool() = ProofOfAgeGenerationStore(PoaGeneration(
    generationId = 1,
    statusReferences = (0 until 30).map { "status-$it" },
    entries = (0 until 30).associateWith { PoolEntryState.AVAILABLE }.toMutableMap(),
))

private fun signingClient(
    manifest: KeyLaneManifest,
    adapter: SecureKeyAdapter,
    clock: Clock = Clock.fixed(claimedSigningTime, ZoneOffset.UTC),
) = SyntheticDeviceSigningClient(manifest, adapter, null, clock)

private fun handoffRequest(channel: HandoffChannel, seed: Int): PurposeBoundHandoffRequest = when (channel) {
    HandoffChannel.SELF_CARE -> PurposeBoundHandoffRequest(
        channel, HandoffPurpose.LOST_UNIT_RECOVERY, "selfcare.bg-open-wallet.test", psrB64(seed, 16), setOf("unit_reference"),
    )
    HandoffChannel.SUPPORT -> PurposeBoundHandoffRequest(
        channel, HandoffPurpose.TECHNICAL_SUPPORT, "support.bg-open-wallet.test", psrB64(seed, 16), setOf("case_summary"),
    )
    HandoffChannel.CONTROLLER_RIGHTS -> PurposeBoundHandoffRequest(
        channel, HandoffPurpose.CONTROLLER_RIGHTS_ACTION, "rights.bg-open-wallet.test", psrB64(seed, 16),
        setOf("action", "controller_reference"),
    )
}

private fun appFile(relative: String): File = listOf(File(relative), File("apps/android-wallet/$relative")).single(File::isFile)

private fun repositoryFile(relative: String): File = (
    sequenceOf(File("/workspace", relative)) +
        generateSequence(File(System.getProperty("user.dir")).absoluteFile) { it.parentFile }.map { File(it, relative) }
    ).firstOrNull(File::isFile)
    ?: error("repository canon file is absent: $relative")

private fun readTransportStatesFromCanon(): Set<String> {
    val lines = repositoryFile("baseline/test-profiles/onboarding-synthetic-v1.yaml").readLines()
    val section = lines.indexOfFirst { it == "synthetic_handoffs:" }
    check(section >= 0)
    val states = lines.drop(section).dropWhile { it.trim() != "states:" }.drop(1)
        .takeWhile { it.trimStart().startsWith("-") }
        .map { it.substringAfter('-').trim() }
        .toSet()
    check(states.isNotEmpty())
    return states
}

private fun readRightsDispositionsFromCanon(): Set<String> {
    val selfCare = repositoryFile("docs/components/app-selfcare.md").readLines().single { "| `CTR-042` |" in it }
    val appAnd = repositoryFile("docs/components/app-and.md").readLines()
        .single { "`CTR-042`" in it && "hand-off/acceptance/partial/retained/processor-pending/completed" in it }
    val exact = Regex("hand-off/accepted/partial/retained/processor-pending/completed").find(selfCare)?.value
        ?: error("CTR-042 rights disposition canon is absent")
    val appAndEquivalent = Regex("hand-off/acceptance/partial/retained/processor-pending/completed").find(appAnd)?.value
        ?: error("APP-AND CTR-042 disposition canon is absent")
    check(appAndEquivalent.replace("acceptance", "accepted") == exact)
    return exact.split('/').toSet()
}

private data class PadesInspection(
    val embeddedLeaf: X509Certificate,
    val signedAttributeOids: Set<String>,
    val claimedSigningTime: Instant,
)

private fun inspectPades(pdf: ByteArray, expectedClaimedSigningTime: Instant): PadesInspection {
    val text = pdf.toString(StandardCharsets.ISO_8859_1)
    check("/Type /Sig" in text)
    check("/Filter /Adobe.PPKLite" in text)
    check("/SubFilter /ETSI.CAdES.detached" in text)
    val rangeMatch = Regex("/ByteRange \\[(\\d+) (\\d+) (\\d+) (\\d+)]").find(text)
        ?: error("PDF ByteRange is absent")
    val range = rangeMatch.groupValues.drop(1).map(String::toInt)
    check(range[0] == 0 && range[1] > 0 && range[2] > range[1] && range[2] + range[3] == pdf.size)
    val signingTimeMatch = Regex("/M \\(D:(\\d{14})Z\\)").find(text)
        ?: error("PDF claimed signing time /M is absent")
    check(signingTimeMatch.range.last < range[1] || signingTimeMatch.range.first >= range[2]) {
        "PDF claimed signing time /M is outside the signed ByteRange"
    }
    val parsedSigningTime = Instant.from(pdfDateParser.parse(signingTimeMatch.groupValues[1]))
    check(parsedSigningTime == expectedClaimedSigningTime) { "PDF claimed signing time /M does not equal the injected clock" }
    val contentsMarker = "/Contents <"
    val contentsStart = text.indexOf(contentsMarker, rangeMatch.range.last).let { it + contentsMarker.length }
    val contentsEnd = text.indexOf('>', contentsStart)
    check(contentsStart - 1 == range[1] && contentsEnd + 1 == range[2])
    val byteRange = pdf.copyOfRange(0, range[1]) + pdf.copyOfRange(range[2], pdf.size)
    val contentsHex = text.substring(contentsStart, contentsEnd)
    val paddedContents = contentsHex.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
    val cmsLength = DerTestReader.encodedLength(paddedContents)
    check(paddedContents.copyOfRange(cmsLength, paddedContents.size).all { it == 0.toByte() })
    val contentInfo = DerTestReader(paddedContents.copyOf(cmsLength)).readSingle(0x30)
    val contentInfoFields = contentInfo.children()
    check(contentInfoFields[0].oid() == "1.2.840.113549.1.7.2")
    val signedData = contentInfoFields[1].children().single()
    val signedDataFields = signedData.children()
    check(signedDataFields[0].integer() == BigInteger.ONE)
    check(signedDataFields[1].children().single().children().single().oid() == "2.16.840.1.101.3.4.2.1")
    check(signedDataFields[2].children().single().oid() == "1.2.840.113549.1.7.1")
    val certificates = signedDataFields[3].children().map {
        CertificateFactory.getInstance("X.509").generateCertificate(ByteArrayInputStream(it.encoded)) as X509Certificate
    }
    val signerInfo = signedDataFields[4].children().single()
    val signerFields = signerInfo.children()
    check(signerFields[2].children().single().oid() == "2.16.840.1.101.3.4.2.1")
    check(signerFields[4].children().single().oid() == "1.2.840.10045.4.3.2")
    val signedAttributesNode = signerFields[3]
    check(signedAttributesNode.tag == 0xa0)
    val attributes = signedAttributesNode.children().associateBy { it.children()[0].oid() }
    check(attributes.keys == setOf(
        "1.2.840.113549.1.9.3",
        "1.2.840.113549.1.9.4",
        "1.2.840.113549.1.9.16.2.47",
    ))
    val contentType = requireNotNull(attributes["1.2.840.113549.1.9.3"]).children()[1]
        .children().single().oid()
    check(contentType == "1.2.840.113549.1.7.1")
    val messageDigest = requireNotNull(attributes["1.2.840.113549.1.9.4"]).children()[1]
        .children().single().content
    check(messageDigest.contentEquals(Encoding.sha256(byteRange)))
    val signerSerial = signerFields[1].children()[1].integer()
    val leaf = certificates.single { it.serialNumber == signerSerial }
    val signingCertificateDigest = requireNotNull(attributes["1.2.840.113549.1.9.16.2.47"])
        .firstDescendant(0x04).content
    check(signingCertificateDigest.contentEquals(Encoding.sha256(leaf.encoded)))
    val signedAttributesDer = signedAttributesNode.encoded.copyOf().also { it[0] = 0x31 }
    check(runCatching {
        Signature.getInstance("SHA256withECDSA").run {
            initVerify(leaf.publicKey)
            update(signedAttributesDer)
            verify(signerFields[5].content)
        }
    }.getOrDefault(false))
    return PadesInspection(leaf, attributes.keys, parsedSigningTime)
}

private fun omitPadesClaimedSigningTime(pdf: ByteArray): ByteArray = mutatePdfAscii(pdf, "/M (D:", "/X (D:")

private fun alterPadesClaimedSigningTime(pdf: ByteArray): ByteArray = pdf.copyOf().also { result ->
    val marker = "/M (D:"
    val digitOffset = result.toString(StandardCharsets.ISO_8859_1).indexOf(marker) + marker.length
    check(digitOffset >= marker.length)
    result[digitOffset] = if (result[digitOffset] == '0'.code.toByte()) '1'.code.toByte() else '0'.code.toByte()
}

private fun mutatePdfAscii(pdf: ByteArray, original: String, replacement: String): ByteArray {
    check(original.length == replacement.length)
    return pdf.copyOf().also { result ->
        val offset = result.toString(StandardCharsets.ISO_8859_1).indexOf(original)
        check(offset >= 0)
        replacement.toByteArray(StandardCharsets.US_ASCII).copyInto(result, offset)
    }
}

private fun corruptPadesSignature(pdf: ByteArray): ByteArray = mutateCmsOctet(pdf, fromEnd = 1)

private fun corruptPadesMessageDigest(pdf: ByteArray): ByteArray = mutateCmsOctet(pdf, fromEnd = 2)

private fun mutateCmsOctet(pdf: ByteArray, fromEnd: Int): ByteArray {
    val result = pdf.copyOf()
    val text = result.toString(StandardCharsets.ISO_8859_1)
    val start = text.indexOf("/Contents <") + "/Contents <".length
    val end = text.indexOf('>', start)
    val cms = text.substring(start, end).chunked(2).map { it.toInt(16).toByte() }.toByteArray()
    val root = DerTestReader(cms.copyOf(DerTestReader.encodedLength(cms))).readSingle(0x30)
    val signerFields = root.children()[1].children().single().children()[4].children().single().children()
    val target = if (fromEnd == 1) signerFields[5] else {
        val attrs = signerFields[3].children().associateBy { it.children()[0].oid() }
        requireNotNull(attrs["1.2.840.113549.1.9.4"]).children()[1].children().single()
    }
    val absolute = start + target.contentOffset * 2
    result[absolute] = if (result[absolute] == '0'.code.toByte()) '1'.code.toByte() else '0'.code.toByte()
    return result
}

private fun corruptPadesByteRange(pdf: ByteArray): ByteArray {
    val result = pdf.copyOf()
    val marker = "/ByteRange ["
    val offset = result.toString(StandardCharsets.ISO_8859_1).indexOf(marker) + marker.length + 19
    result[offset] = if (result[offset] == '0'.code.toByte()) '1'.code.toByte() else '0'.code.toByte()
    return result
}

private data class DerTestNode(val tag: Int, val content: ByteArray, val encoded: ByteArray, val contentOffset: Int) {
    fun children(): List<DerTestNode> = DerTestReader(content, contentOffset).readAll()
    fun oid(): String = DerTestReader.decodeOid(content)
    fun integer(): BigInteger = BigInteger(content)
    fun firstDescendant(expectedTag: Int): DerTestNode {
        if (tag == expectedTag) return this
        return children().firstNotNullOfOrNull { runCatching { it.firstDescendant(expectedTag) }.getOrNull() }
            ?: error("DER descendant tag $expectedTag is absent")
    }
}

private class DerTestReader(private val bytes: ByteArray, private val baseOffset: Int = 0) {
    private var offset = 0

    fun readSingle(expectedTag: Int): DerTestNode = readNode().also {
        check(it.tag == expectedTag && offset == bytes.size)
    }

    fun readAll(): List<DerTestNode> = buildList { while (offset < bytes.size) add(readNode()) }

    private fun readNode(): DerTestNode {
        val start = offset
        val tag = readByte()
        val firstLength = readByte()
        val length = if (firstLength and 0x80 == 0) firstLength else {
            val octets = firstLength and 0x7f
            check(octets in 1..4)
            (0 until octets).fold(0) { value, _ -> (value shl 8) or readByte() }
        }
        val contentStart = offset
        check(length >= 0 && offset + length <= bytes.size)
        offset += length
        return DerTestNode(
            tag,
            bytes.copyOfRange(contentStart, offset),
            bytes.copyOfRange(start, offset),
            baseOffset + contentStart,
        )
    }

    private fun readByte(): Int = (bytes[offset++].toInt() and 0xff)

    companion object {
        fun encodedLength(bytes: ByteArray): Int {
            check(bytes.size >= 2)
            val first = bytes[1].toInt() and 0xff
            if (first and 0x80 == 0) return 2 + first
            val octets = first and 0x7f
            check(octets in 1..4 && bytes.size >= 2 + octets)
            val content = (0 until octets).fold(0) { value, index -> (value shl 8) or (bytes[2 + index].toInt() and 0xff) }
            return 2 + octets + content
        }

        fun decodeOid(bytes: ByteArray): String {
            check(bytes.isNotEmpty())
            val first = bytes[0].toInt() and 0xff
            val arcs = mutableListOf((first / 40).coerceAtMost(2).toLong(), (first - minOf(first / 40, 2) * 40).toLong())
            var value = 0L
            bytes.drop(1).forEach { byte ->
                val unsigned = byte.toInt() and 0xff
                value = (value shl 7) or (unsigned and 0x7f).toLong()
                if (unsigned and 0x80 == 0) {
                    arcs += value
                    value = 0
                }
            }
            check(value == 0L)
            return arcs.joinToString(".")
        }
    }
}

private fun minimalPdf(): ByteArray {
    val header = "%PDF-1.7\n%synthetic\n"
    val object1 = "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n"
    val object2 = "2 0 obj\n<< /Type /Pages /Count 0 /Kids [] >>\nendobj\n"
    val offset1 = header.toByteArray(StandardCharsets.US_ASCII).size
    val offset2 = (header + object1).toByteArray(StandardCharsets.US_ASCII).size
    val xrefOffset = (header + object1 + object2).toByteArray(StandardCharsets.US_ASCII).size
    return buildString {
        append(header)
        append(object1)
        append(object2)
        append("xref\n0 3\n0000000000 65535 f \n")
        append(offset1.toString().padStart(10, '0')).append(" 00000 n \n")
        append(offset2.toString().padStart(10, '0')).append(" 00000 n \n")
        append("trailer\n<< /Size 3 /Root 1 0 R >>\nstartxref\n$xrefOffset\n%%EOF\n")
    }.toByteArray(StandardCharsets.US_ASCII)
}

private fun psrB64(seed: Int, size: Int): String = Encoding.base64Url(ByteArray(size) { (seed + it).toByte() })
private fun digestPsr(label: String): String = digestPsr(label.toByteArray())
private fun digestPsr(bytes: ByteArray): String = Encoding.lowercaseHex(Encoding.sha256(bytes))

private fun assertPsrFails(block: () -> Unit) {
    val failure = runCatching(block).exceptionOrNull()
    check(failure is IllegalArgumentException || failure is IllegalStateException) { "expected fail-closed rejection: $failure" }
}

private infix fun Byte.xor(value: Int): Byte = (toInt() xor value).toByte()
