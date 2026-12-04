package bg.openwallet.verifier.proximity

import bg.openwallet.androidwallet.CanonicalJson
import bg.openwallet.androidwallet.EcdsaP1363
import bg.openwallet.androidwallet.JsonArray
import bg.openwallet.androidwallet.JsonNumber
import bg.openwallet.androidwallet.JsonObject
import bg.openwallet.androidwallet.X509Certificates
import bg.openwallet.androidwallet.JsonString
import java.math.BigInteger
import java.net.URI
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.PublicKey
import java.security.cert.CertificateFactory
import java.security.cert.X509CRL
import java.security.cert.X509Certificate
import java.security.spec.X509EncodedKeySpec
import java.time.Duration
import java.time.Instant
import java.util.Base64

/** Trust material from the run's verified release projection, provisioned with the verifier. */
class PoaVerifierTrust(
    val runId: String,
    val statusIssuer: String,
    val statusRoots: List<X509Certificate>,
    private val signingHistory: List<Signer>,
    private val documentSignerCrl: X509CRL?,
    val plannedTeardown: Instant? = null,
    val trustProjectionSigners: List<TrustProjectionSigner> = emptyList(),
) {
    data class Signer(
        val logicalId: String,
        val kid: String,
        val certificateDigest: String,
        val spkiDigest: String,
        val state: String,
        val signingNotBefore: Instant,
        val signingNotAfter: Instant,
    )

    data class TrustProjectionSigner(
        val kid: String,
        val publicKey: PublicKey,
        val state: String,
        val signingNotBefore: Instant,
        val signingNotAfter: Instant,
    ) {
        init {
            X509Certificates.requireP256(publicKey)
            require(kid == keyVersion(TRUST_PROJECTION_SIGNER, publicKey.encoded)) {
                "Trust projection signer kid mismatch"
            }
            require(state in setOf("CURRENT", "RETIRED_VALIDATION_ONLY", "NEXT", "REVOKED")) {
                "Unsupported trust projection signer state: $state"
            }
            require(signingNotBefore.isBefore(signingNotAfter)) {
                "Invalid trust projection signer interval"
            }
        }
    }

    init {
        val decoded = Base64.getUrlDecoder().decode(runId)
        require(decoded.size == 16 && Base64.getUrlEncoder().withoutPadding().encodeToString(decoded) == runId)
        val issuer = URI.create(statusIssuer)
        require(issuer.scheme == "https" && issuer.host != null && issuer.rawUserInfo == null &&
            issuer.rawQuery == null && issuer.rawFragment == null && issuer.rawPath.isEmpty())
        require(statusRoots.isNotEmpty() && signingHistory.map(Signer::kid).distinct().size == signingHistory.size)
        require(trustProjectionSigners.map(TrustProjectionSigner::kid).distinct().size == trustProjectionSigners.size)
    }

    internal fun requireSigner(logicalId: String, kid: String, certificate: X509Certificate, signedAt: Instant): Signer {
        val spki = certificate.publicKey.encoded
        require(kid == keyVersion(logicalId, spki))
        val certDigest = digest(certificate.encoded).hex()
        val spkiDigest = digest(spki).hex()
        return signingHistory.firstOrNull {
            it.logicalId == logicalId && it.kid == kid &&
                it.certificateDigest == certDigest && it.spkiDigest == spkiDigest &&
                it.state in setOf("CURRENT", "RETIRED_VALIDATION_ONLY") &&
                !signedAt.isBefore(it.signingNotBefore) && signedAt.isBefore(it.signingNotAfter)
        } ?: throw IllegalArgumentException("Proof-of-age signer is outside its authorized signing history")
    }

    fun requireDocumentSignerRecord(leaf: X509Certificate, iaca: X509Certificate, signedAt: Instant, now: Instant): Signer {
        val crl = documentSignerCrl ?: throw CredentialStatusUnknown("Document signer CRL is unavailable")
        require(leaf.issuerX500Principal == iaca.subjectX500Principal)
        val point = distributionPoint()
        val points = ExtensionDer(innerExtension(leaf.getExtensionValue("2.5.29.31"), 0x30))
        require(fullName(ExtensionDer(points.only(0x30)).only(0xa0)) == point) {
            "Document signer CRL distribution point differs from the signed CRL"
        }
        crlHead(listOf(iaca), now)
        if (crl.isRevoked(leaf)) throw CredentialRevoked()
        return requireSigner(DOCUMENT_SIGNER, keyVersion(DOCUMENT_SIGNER, leaf.publicKey.encoded), leaf, signedAt)
    }

    fun requireDocumentSigner(leaf: X509Certificate, iaca: X509Certificate, signedAt: Instant, now: Instant) {
        requireDocumentSignerRecord(leaf, iaca, signedAt, now)
    }

    data class CrlHead(val issuerSpki: String, val point: String, val number: BigInteger, val sha256: String)

    fun crlHead(iacaRoots: List<X509Certificate>, now: Instant? = null): CrlHead {
        val crl = requireNotNull(documentSignerCrl)
        require(crl.version == 2 && crl.criticalExtensionOIDs.orEmpty().all { it == "2.5.29.28" })
        val issuer = iacaRoots.singleOrNull { root ->
            root.subjectX500Principal == crl.issuerX500Principal && root.keyUsage?.getOrNull(6) == true &&
                runCatching { crl.verify(root.publicKey) }.isSuccess
        } ?: throw IllegalArgumentException("Untrusted document signer CRL issuer")
        require(statusRoots.none { it.encoded.contentEquals(issuer.encoded) }) { "Status and document roots must be distinct" }
        val point = distributionPoint(issuer)
        val from = crl.thisUpdate.toInstant()
        val until = requireNotNull(crl.nextUpdate).toInstant()
        require(from < until && Duration.between(from, until) <= Duration.ofDays(1))
        if (now != null) require(now >= from && now < until)
        val encoded = innerExtension(crl.getExtensionValue("2.5.29.20"), 0x02)
        val number = BigInteger(encoded)
        require(number.signum() >= 0 && encoded.size <= 20 && encoded.contentEquals(number.toByteArray()))
        return CrlHead(digest(issuer.publicKey.encoded).hex(), point, number, digest(crl.encoded).hex())
    }

    private fun distributionPoint(issuer: X509Certificate? = null): String {
        val crl = requireNotNull(documentSignerCrl)
        val expected = URI("https", "trust.bg-open-wallet.test", "/mdoc/eu.europa.ec.av.1/crl/$runId.crl", null).toASCIIString()
        val idp = crl.getExtensionValue("2.5.29.28")?.let { extension ->
            fullName(ExtensionDer(innerExtension(extension, 0x30)).only(0xa0))
        }
        val namespace = crl.getExtensionValue("1.3.6.1.4.1.55555.1.1")?.let { extension ->
            val values = ExtensionDer(innerExtension(extension, 0x30))
            require(values.text(0x0c) == PROFILE && values.text(0x0c) == runId)
            val rootVersion = values.text(0x0c)
            if (issuer != null) {
                val keyID = Base64.getUrlEncoder().withoutPadding().encodeToString(digest(issuer.publicKey.encoded))
                require(rootVersion.substringBeforeLast('.').isNotEmpty() && rootVersion.substringAfterLast('.') == keyID)
            }
            values.text(0x0c).also { values.requireEnd() }
        }
        require(idp != null || namespace != null) { "Document signer CRL has no distribution point" }
        require((idp == null || idp == expected) && (namespace == null || namespace == expected))
        return expected
    }

    companion object {
        const val STATUS_SIGNER = "poa-status-signer"
        const val DOCUMENT_SIGNER = "poa-mdoc-document-signer"
        const val TRUST_PROJECTION_SIGNER = "trust-projection-signer"
        const val TRUST_PROJECTION_TYP = "application/vnd.bg-open-wallet.trust-projection.v1+jws"
        const val PROFILE = "onboarding-synthetic-v1"
        private const val ORDINARY_PROJECTION_LIFETIME_SECONDS = 86_400L
        private const val FINAL_TEARDOWN_PROJECTION_LIFETIME_SECONDS = 744L * 3_600L
        private const val MAX_CLOCK_SKEW_SECONDS = 300L
        private val HEX_64 = Regex("^[0-9a-f]{64}$")

        fun keyVersion(logicalId: String, spki: ByteArray): String =
            logicalId + "." + Base64.getUrlEncoder().withoutPadding().encodeToString(digest(spki))

        private fun digest(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)

        data class SignedRefresh(val sequence: Long, val trust: PoaVerifierTrust, val compactDigest: String? = null)

        data class TrustProjectionHead(
            val sequence: Long,
            val digest: String,
            val issuedAt: Instant,
            val expiresAt: Instant,
        )

        data class SignedTrustProjection(
            val head: TrustProjectionHead,
            val trust: PoaVerifierTrust,
        )

        fun isCanonicalTrustProjectionJws(compact: String): Boolean = runCatching {
            val parts = compact.trim().split('.')
            if (parts.size != 3) return@runCatching false
            val header = CanonicalJson.parseCanonical(Base64.getUrlDecoder().decode(parts[0]), "header") as? JsonObject
                ?: return@runCatching false
            (header.values["typ"] as? JsonString)?.value == TRUST_PROJECTION_TYP
        }.getOrDefault(false)

        /**
         * Verifies a contiguous canonical `PROJECTION_TRUST` compact JWS chain signed by authorized
         * `trust-projection-signer` keys (`application/vnd.bg-open-wallet.trust-projection.v1+jws`).
         */
        fun importTrustProjectionChain(
            chain: List<String>,
            trustedSigners: List<TrustProjectionSigner>,
            now: Instant,
            priorHead: TrustProjectionHead? = null,
            expectedRunId: String? = null,
            plannedTeardown: Instant? = null,
            fallbackCrlBytes: ByteArray? = null,
        ): SignedTrustProjection {
            require(chain.size in 1..3_000) { "Trust projection chain length out of bounds" }
            require(trustedSigners.isNotEmpty()) { "No authorized trust-projection-signer configured" }
            val encoder = Base64.getUrlEncoder().withoutPadding()
            val decoder = Base64.getUrlDecoder()
            var activeSigners = trustedSigners.associateBy(TrustProjectionSigner::kid)
            var previousHead = priorHead
            var resolvedRunId = expectedRunId
            var latestTrust: PoaVerifierTrust? = null

            for ((index, rawCompact) in chain.withIndex()) {
                val compact = rawCompact.trim()
                val isHead = index == chain.lastIndex
                require(compact.length in 1..(2 * 1024 * 1024)) { "Trust projection JWS out of bounds" }
                val parts = compact.split('.')
                require(parts.size == 3 && parts.all { it.matches(Regex("[A-Za-z0-9_-]+")) }) {
                    "Trust projection entry is not a compact JWS"
                }
                val decoded = parts.map { part ->
                    decoder.decode(part).also { require(encoder.encodeToString(it) == part) { "Non-canonical base64url" } }
                }
                val header = CanonicalJson.parseCanonical(decoded[0], "trust projection header") as? JsonObject
                    ?: throw IllegalArgumentException("Trust projection header must be a JSON object")
                require(header.values.keys == setOf("alg", "kid", "typ")) { "Trust projection header fields mismatch" }
                require((header.values["alg"] as? JsonString)?.value == "ES256") { "Trust projection alg must be ES256" }
                require((header.values["typ"] as? JsonString)?.value == TRUST_PROJECTION_TYP) {
                    "Unexpected trust projection typ"
                }
                val kid = (header.values["kid"] as? JsonString)?.value
                    ?: throw IllegalArgumentException("Missing trust projection kid")
                val signer = activeSigners[kid]
                    ?: throw IllegalArgumentException("Unknown trust-projection-signer: $kid")
                val allowedStates = if (isHead) {
                    setOf("CURRENT", "NEXT")
                } else {
                    setOf("CURRENT", "RETIRED_VALIDATION_ONLY", "NEXT")
                }
                require(signer.state in allowedStates) {
                    "Trust-projection-signer state is not authorized: ${signer.state}"
                }
                val signingInput = "${parts[0]}.${parts[1]}".toByteArray(Charsets.US_ASCII)
                require(
                    decoded[2].size == EcdsaP1363.SIGNATURE_BYTES &&
                        EcdsaP1363.verify(signer.publicKey, signingInput, decoded[2], requireLowS = true),
                ) { "Trust projection signature verification failed" }

                val compactDigest = digest(compact.toByteArray(Charsets.US_ASCII)).hex()
                val envelope = CanonicalJson.parseCanonical(decoded[1], "trust projection payload") as? JsonObject
                    ?: throw IllegalArgumentException("Trust projection payload must be a JSON object")
                require(
                    envelope.values.keys == setOf(
                        "profile_id", "run_id", "sequence", "issued_at", "expires_at",
                        "previous_digest", "payload_digest", "payload",
                    ),
                ) { "Trust projection envelope fields mismatch" }
                fun JsonObject.reqStr(name: String) = (values[name] as? JsonString)?.value
                    ?: throw IllegalArgumentException("Missing string $name")
                fun JsonObject.reqNum(name: String) = (values[name] as? JsonNumber)?.value
                    ?: throw IllegalArgumentException("Missing integer $name")

                require(envelope.reqStr("profile_id") == PROFILE) { "Trust projection profile_id mismatch" }
                val runId = envelope.reqStr("run_id")
                if (resolvedRunId != null) {
                    require(runId == resolvedRunId) { "Trust projection run_id mismatch" }
                } else {
                    resolvedRunId = runId
                }
                val sequence = envelope.reqNum("sequence")
                require(sequence in 0L..9_007_199_254_740_991L) { "Trust projection sequence out of bounds" }
                val previousDigest = envelope.reqStr("previous_digest")
                require(HEX_64.matches(previousDigest)) { "Invalid previous_digest" }
                val issuedAt = Instant.parse(envelope.reqStr("issued_at"))
                val expiresAt = Instant.parse(envelope.reqStr("expires_at"))

                require(!issuedAt.isBefore(signer.signingNotBefore) && issuedAt.isBefore(signer.signingNotAfter)) {
                    "Trust projection issued_at outside trust-projection-signer signing interval"
                }
                require(!issuedAt.isAfter(now.plusSeconds(MAX_CLOCK_SKEW_SECONDS))) {
                    "Trust projection issued_at exceeds allowed clock skew"
                }

                val prev = previousHead
                if (prev == null) {
                    require(sequence == 0L && previousDigest == "0".repeat(64)) {
                        "Initial trust projection link must be genesis (sequence=0, zero previous_digest)"
                    }
                } else if (compactDigest == prev.digest) {
                    require(sequence == prev.sequence && issuedAt == prev.issuedAt && expiresAt == prev.expiresAt) {
                        "Idempotent trust projection head fields mismatch"
                    }
                } else {
                    require(sequence == prev.sequence + 1 && previousDigest == prev.digest) {
                        "Trust projection chain break: expected contiguous sequence ${prev.sequence + 1} linking ${prev.digest}"
                    }
                    require(!issuedAt.isBefore(prev.issuedAt)) {
                        "Trust projection issued_at regressed"
                    }
                }

                val payloadObj = envelope.values["payload"] as? JsonObject
                    ?: throw IllegalArgumentException("Trust projection payload member must be an object")
                val expectedPayloadDigest = digest(CanonicalJson.encode(payloadObj)).hex()
                require(envelope.reqStr("payload_digest") == expectedPayloadDigest) {
                    "Trust projection payload_digest mismatch"
                }

                val effectiveTeardown = (payloadObj.values["planned_teardown"] as? JsonString)?.value?.let(Instant::parse)
                    ?: plannedTeardown
                val expectedExpiresAt = if (effectiveTeardown != null && issuedAt == effectiveTeardown) {
                    require(isHead) { "Final teardown trust projection must be the terminal chain head" }
                    issuedAt.plusSeconds(FINAL_TEARDOWN_PROJECTION_LIFETIME_SECONDS)
                } else {
                    issuedAt.plusSeconds(ORDINARY_PROJECTION_LIFETIME_SECONDS)
                }
                require(expiresAt == expectedExpiresAt) {
                    "Trust projection validity window does not match profile contract"
                }

                val embeddedCrlBytes = (payloadObj.values["document_signer_crl"] as? JsonString)?.value?.let {
                    Base64.getDecoder().decode(it)
                } ?: fallbackCrlBytes
                val parsedTrust = fromPayloadObject(payloadObj, runId, embeddedCrlBytes, effectiveTeardown)

                if (signer.state == "NEXT") {
                    // trust_projection_rotation_exception: NEXT may sign the atomic cutover successor ONLY if it became CURRENT in this projection.
                    val promoted = parsedTrust.trustProjectionSigners.firstOrNull { it.kid == signer.kid }
                    require(promoted != null && promoted.state == "CURRENT") {
                        "NEXT trust-projection-signer did not become CURRENT at cutover"
                    }
                }
                if (parsedTrust.trustProjectionSigners.isNotEmpty()) {
                    activeSigners = parsedTrust.trustProjectionSigners.associateBy(TrustProjectionSigner::kid)
                }

                previousHead = TrustProjectionHead(sequence, compactDigest, issuedAt, expiresAt)
                latestTrust = parsedTrust
            }

            val finalHead = checkNotNull(previousHead)
            require(now.isBefore(finalHead.expiresAt)) { "Trust projection head has expired" }
            return SignedTrustProjection(finalHead, checkNotNull(latestTrust))
        }

        fun importRefresh(compact: String, operatorAnchors: List<X509Certificate>, now: Instant): SignedRefresh {
            val parts = compact.split('.')
            require(parts.size == 3 && parts.all { it.matches(Regex("[A-Za-z0-9_-]+")) })
            val encoder = Base64.getUrlEncoder().withoutPadding()
            val decoded = parts.map { part ->
                Base64.getUrlDecoder().decode(part).also { require(encoder.encodeToString(it) == part) }
            }
            val header = CanonicalJson.parse(decoded[0], "verifier trust refresh header") as JsonObject
            require(header.values == mapOf("alg" to JsonString("ES256"), "typ" to JsonString("bgow-verifier-poa-trust+jwt")))
            val signingInput = (parts[0] + "." + parts[1]).toByteArray(Charsets.US_ASCII)
            require(operatorAnchors.any { anchor ->
                runCatching {
                    anchor.checkValidity(java.util.Date.from(now))
                    X509Certificates.requireP256(anchor.publicKey)
                    EcdsaP1363.verify(anchor.publicKey, signingInput, decoded[2])
                }.getOrDefault(false)
            }) { "Proof-of-age trust refresh signature is untrusted" }
            val payload = CanonicalJson.parse(decoded[1], "verifier trust refresh payload") as JsonObject
            require(payload.values.keys == setOf("sequence", "projection", "document_signer_crl"))
            val sequence = (payload.values.getValue("sequence") as JsonNumber).value
            require(sequence > 0)
            val projection = (payload.values.getValue("projection") as JsonString).value
            val crl = Base64.getDecoder().decode((payload.values.getValue("document_signer_crl") as JsonString).value)
            val compactDigest = digest(compact.toByteArray(Charsets.US_ASCII)).hex()
            return SignedRefresh(sequence, fromRelease(projection, crl), compactDigest)
        }

        fun fromRelease(encoded: String, crlBytes: ByteArray): PoaVerifierTrust {
            val root = CanonicalJson.parse(encoded.toByteArray(Charsets.UTF_8), "verifier trust") as JsonObject
            val runId = (root.values.getValue("run_id") as JsonString).value
            require((root.values.getValue("profile_id") as JsonString).value == PROFILE)
            val teardown = (root.values["planned_teardown"] as? JsonString)?.value?.let(Instant::parse)
            return fromPayloadObject(root, runId, crlBytes, teardown)
        }

        private fun fromPayloadObject(
            root: JsonObject,
            runId: String,
            crlBytes: ByteArray?,
            plannedTeardown: Instant?,
        ): PoaVerifierTrust {
            fun JsonObject.string(name: String) = (values.getValue(name) as JsonString).value
            val keyHistoryRaw = (root.values.getValue("key_history") as JsonArray).values
            val history = ArrayList<Signer>()
            val projectionSigners = ArrayList<TrustProjectionSigner>()
            for (raw in keyHistoryRaw) {
                val row = raw as JsonObject
                val logicalId = row.string("logical_key_id")
                when (logicalId) {
                    STATUS_SIGNER, DOCUMENT_SIGNER -> {
                        history += Signer(
                            logicalId = logicalId,
                            kid = row.string("key_version_id"),
                            certificateDigest = row.string("certificate_der_sha256"),
                            spkiDigest = row.string("spki_sha256"),
                            state = row.string("state"),
                            signingNotBefore = Instant.parse(row.string("signing_not_before")),
                            signingNotAfter = Instant.parse(row.string("signing_not_after")),
                        )
                    }
                    TRUST_PROJECTION_SIGNER -> {
                        val spkiB64 = (row.values["spki_der"] as? JsonString)?.value
                            ?: (row.values["signer_spki"] as? JsonString)?.value
                        if (spkiB64 != null) {
                            val spkiDer = Base64.getDecoder().decode(spkiB64)
                            val pubKey = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(spkiDer))
                            projectionSigners += TrustProjectionSigner(
                                kid = row.string("key_version_id"),
                                publicKey = pubKey,
                                state = row.string("state"),
                                signingNotBefore = Instant.parse(row.string("signing_not_before")),
                                signingNotAfter = Instant.parse(row.string("signing_not_after")),
                            )
                        }
                    }
                }
            }
            val roots = (root.values.getValue("status_roots") as JsonArray).values.map {
                X509Certificates.parse(Base64.getDecoder().decode((it as JsonString).value))
            }
            val crl = crlBytes?.let { bytes ->
                (CertificateFactory.getInstance("X.509").generateCRL(bytes.inputStream()) as X509CRL).also {
                    require(it.encoded.contentEquals(bytes))
                }
            }
            return PoaVerifierTrust(
                runId = runId,
                statusIssuer = root.string("status_issuer"),
                statusRoots = roots,
                signingHistory = history,
                documentSignerCrl = crl,
                plannedTeardown = plannedTeardown,
                trustProjectionSigners = projectionSigners,
            )
        }
    }
}

private fun innerExtension(encoded: ByteArray?, tag: Int) =
    ExtensionDer(ExtensionDer(requireNotNull(encoded)).only(0x04)).only(tag)

private fun fullName(encoded: ByteArray) =
    ExtensionDer(ExtensionDer(encoded).only(0xa0)).run {
        text(0x86).also { requireEnd() }
    }

private class ExtensionDer(private val bytes: ByteArray) {
    private var offset = 0

    fun requireEnd() = require(offset == bytes.size) { "Unexpected DER extension fields" }

    fun only(tag: Int): ByteArray = read(tag).also { requireEnd() }

    fun text(tag: Int): String {
        val value = read(tag)
        require(value.isNotEmpty() && value.all { it.toInt() in 0x21..0x7e })
        return value.toString(Charsets.US_ASCII)
    }

    private fun read(tag: Int): ByteArray {
        require(bytes.getOrNull(offset++)?.toInt()?.and(0xff) == tag)
        val first = requireNotNull(bytes.getOrNull(offset++)).toInt() and 0xff
        val length = if (first < 128) first else {
            val count = first and 0x7f
            require(count in 1..3 && offset + count <= bytes.size && bytes[offset].toInt() != 0)
            var size = 0
            repeat(count) { size = (size shl 8) or (bytes[offset++].toInt() and 0xff) }
            require(size >= 128)
            size
        }
        require(length <= bytes.size - offset)
        return bytes.copyOfRange(offset, offset + length).also { offset += length }
    }
}

private fun ByteArray.hex(): String = joinToString("") { "%02x".format(it) }

/** Offline provisioning format: one compact, issuer-signed status list JWS per line. */
class VerifierStatusListBundle private constructor(
    private val snapshots: Map<String, ByteArray>,
    val heads: Map<String, Head>,
) {
    data class Head(val issuedAt: Instant, val sha256: String)

    fun requireSuccessor(previous: VerifierStatusListBundle) {
        require(heads.keys.containsAll(previous.heads.keys)) { "Status bundle omits a provisioned URI" }
        for ((uri, accepted) in previous.heads) {
            val candidate = heads.getValue(uri)
            require(candidate.issuedAt > accepted.issuedAt || candidate == accepted) { "Status list rollback or fork" }
        }
    }

    internal fun snapshot(uri: String): ByteArray? = snapshots[uri]

    /** Verify every snapshot before replacing the operator's previous bundle. */
    fun authenticate(trust: PoaVerifierTrust, now: Instant) {
        val verifier = TokenStatusListVerifier()
        for ((uri, token) in snapshots) {
            verifier.verifyPoa(token, uri, now, trust)
        }
    }

    companion object {
        const val MAX_BYTES = 4 * 1024 * 1024
        private const val MAX_SNAPSHOTS = 128
        private const val MAX_TOKEN_BYTES = 1024 * 1024
        private val compactJws = Regex("[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+")

        fun parse(text: String): VerifierStatusListBundle {
            require(text.length in 1..MAX_BYTES) { "Status bundle size out of bounds" }
            val snapshots = linkedMapOf<String, ByteArray>()
            val heads = linkedMapOf<String, Head>()
            val decoder = Base64.getUrlDecoder()
            for (line in text.trim().lineSequence().map(String::trim)) {
                require(snapshots.size < MAX_SNAPSHOTS && line.length <= MAX_TOKEN_BYTES)
                require(compactJws.matches(line)) { "Expected one compact JWS per line" }
                val parts = line.split('.').map(decoder::decode)
                val payload = CanonicalJson.parseResponse(parts[1], "status list payload")
                    as? JsonObject ?: throw StatusListRejected("Expected a status list payload object")
                val subject = (payload.values["sub"] as? JsonString)?.value
                    ?: throw StatusListRejected("Status list has no subject")
                val uri = URI.create(subject)
                require(uri.scheme == "https" && !uri.host.isNullOrEmpty() && uri.userInfo == null && uri.fragment == null)
                val token = line.toByteArray(Charsets.US_ASCII)
                require(snapshots.put(subject, token) == null) { "Duplicate status snapshot URI" }
                val issuedAt = (payload.values["iat"] as? JsonNumber)?.value
                    ?: throw StatusListRejected("Status list has no issuance time")
                heads[subject] = Head(Instant.ofEpochSecond(issuedAt), MessageDigest.getInstance("SHA-256").digest(token).hex())
            }
            require(snapshots.isNotEmpty())
            return VerifierStatusListBundle(snapshots, heads)
        }
    }
}

/** Resolves locally provisioned snapshots under the dedicated proof-of-age status trust domain. */
class OfflineTokenStatusListChecker(
    private val trust: () -> PoaVerifierTrust? = { null },
    maxOfflineAge: Duration = StatusListFreshness.MAX_OFFLINE_AGE,
    private val bundle: () -> VerifierStatusListBundle?,
) : CredentialStatusChecker {
    private val verifier = TokenStatusListVerifier(maxCacheLifetime = maxOfflineAge)

    override fun status(reference: MsoStatusReference, now: Instant, issuingIaca: X509Certificate): CredentialStatus =
        try {
            val statusTrust = trust()
            val token = bundle()?.snapshot(reference.uri)
            if (token == null || statusTrust == null ||
                statusTrust.statusRoots.any { it.encoded.contentEquals(issuingIaca.encoded) }
            ) CredentialStatus.UNKNOWN
            else {
                val verified = verifier.verifyPoa(token, reference.uri, now, statusTrust)
                if (now.isBefore(verified.admissibleUntil)) verified.evidence.status(reference, now)
                else CredentialStatus.UNKNOWN
            }
        } catch (_: RuntimeException) {
            CredentialStatus.UNKNOWN
        }
}
