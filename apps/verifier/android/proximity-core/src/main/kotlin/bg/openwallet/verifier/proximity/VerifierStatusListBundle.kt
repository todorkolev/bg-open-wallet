package bg.openwallet.verifier.proximity

import bg.openwallet.androidwallet.CanonicalJson
import bg.openwallet.androidwallet.EcdsaP1363
import bg.openwallet.androidwallet.JsonArray
import bg.openwallet.androidwallet.JsonNumber
import bg.openwallet.androidwallet.JsonObject
import bg.openwallet.androidwallet.JsonString
import bg.openwallet.androidwallet.JsonValue
import bg.openwallet.androidwallet.X509Certificates
import java.math.BigInteger
import java.net.URI
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.PublicKey
import java.security.cert.CertificateFactory
import java.security.cert.X509CRL
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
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
    val trustedTimeSigners: List<TrustedTimeSigner> = emptyList(),
    val initialTrustProjectionDigest: String? = null,
    val bootstrapDigest: String? = null,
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
        require(trustedTimeSigners.map(TrustedTimeSigner::kid).distinct().size == trustedTimeSigners.size)
        initialTrustProjectionDigest?.let { require(HEX_64.matches(it)) { "Invalid initial trust projection digest" } }
        bootstrapDigest?.let { require(HEX_64.matches(it)) { "Invalid bootstrap digest" } }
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

    fun documentSignerCrlEncoded(): ByteArray? = documentSignerCrl?.encoded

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
        const val TRUSTED_TIME_SIGNER = "trusted-time-signer"
        const val TRUST_PROJECTION_TYP = "application/vnd.bg-open-wallet.trust-projection.v1+jws"
        const val PROFILE = "onboarding-synthetic-v1"
        val CANONICAL_STATUS_ISSUER: String = URI("https", "status.bg-open-wallet.test", null, null).toASCIIString()
        private const val ORDINARY_PROJECTION_LIFETIME_SECONDS = 86_400L
        private const val FINAL_TEARDOWN_PROJECTION_LIFETIME_SECONDS = 744L * 3_600L
        private const val MAX_CLOCK_SKEW_SECONDS = 300L
        private val HEX_64 = Regex("^[0-9a-f]{64}$")
        private val CANONICAL_PROJECTION_PAYLOAD_FIELDS = setOf(
            "schema_version", "profile_id", "run_id", "bootstrap_digest",
            "trust_domains", "key_history", "final_teardown_publication",
        )
        private val FINAL_TEARDOWN_PUBLICATION_FIELDS = setOf(
            "teardown_at", "final_pid_status_snapshot_digest",
            "final_status_list_digests", "final_trusted_time_anchor_digest",
        )
        private val FINAL_STATUS_LIST_DIGEST_FIELDS = setOf("status_type", "list_uri", "compact_jwt_sha256")
        private val TRUST_DOMAIN_ROW_FIELDS = setOf(
            "trust_domain_id", "root_artifact_id", "root_logical_key_id", "root_key_version_id",
            "root_der_sha256", "root_spki_sha256", "purposes", "leaf_records",
            "status", "valid_from", "valid_until",
        )
        private val LEAF_RECORD_FIELDS = setOf(
            "artifact_id", "logical_key_id", "key_version_id", "leaf_der_sha256",
            "leaf_spki_sha256", "issuer_root_der_sha256", "purpose",
            "not_before", "not_after", "status",
        )
        private val KEY_HISTORY_ROW_FIELDS = setOf(
            "logical_key_id", "key_version_id", "artifact_ids", "purpose",
            "algorithm", "public_jwk", "spki_sha256", "certificate_der_sha256",
            "valid_from", "valid_until", "signing_not_before", "signing_not_after",
            "state", "activation_sequence",
        )

        fun keyVersion(logicalId: String, spki: ByteArray): String =
            logicalId + "." + Base64.getUrlEncoder().withoutPadding().encodeToString(digest(spki))

        private fun digest(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)

        data class TrustProjectionHead(
            val sequence: Long,
            val digest: String,
            val issuedAt: Instant,
            val expiresAt: Instant,
            val bootstrapDigest: String? = null,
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
         * Decodes ONLY the exact canonical 7-field `PROJECTION_TRUST` payload schema.
         */
        fun importTrustProjectionChain(
            chain: List<String>,
            trustedSigners: List<TrustProjectionSigner>,
            knownStatusRoots: List<X509Certificate>,
            now: Instant,
            expectedGenesisDigest: String? = null,
            priorHead: TrustProjectionHead? = null,
            expectedRunId: String? = null,
            expectedBootstrapDigest: String? = null,
            plannedTeardown: Instant? = null,
            documentSignerCrlDer: ByteArray? = null,
            allowExpiredHead: Boolean = false,
        ): SignedTrustProjection {
            require(chain.size in 1..3_000) { "Trust projection chain length out of bounds" }
            require(trustedSigners.isNotEmpty()) { "No authorized trust-projection-signer configured" }
            require(knownStatusRoots.isNotEmpty()) { "No status trust root certificates provisioned" }
            val encoder = Base64.getUrlEncoder().withoutPadding()
            val decoder = Base64.getUrlDecoder()
            var activeSigners = trustedSigners.associateBy(TrustProjectionSigner::kid)
            var previousHead = priorHead
            var resolvedRunId = expectedRunId
            var resolvedBootstrapDigest = expectedBootstrapDigest ?: priorHead?.bootstrapDigest
            var resolvedGenesisDigest = expectedGenesisDigest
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
                if (!allowExpiredHead) {
                    require(!issuedAt.isAfter(now.plusSeconds(MAX_CLOCK_SKEW_SECONDS))) {
                        "Trust projection issued_at exceeds allowed clock skew"
                    }
                }

                val prev = previousHead
                if (prev == null) {
                    require(sequence == 0L && previousDigest == "0".repeat(64)) {
                        "Initial trust projection link must be genesis (sequence=0, zero previous_digest)"
                    }
                    val pinnedGenesis = expectedGenesisDigest
                    require(pinnedGenesis != null && HEX_64.matches(pinnedGenesis) && compactDigest == pinnedGenesis) {
                        "Trust projection sequence-0 genesis JWS digest does not match embedded release/bootstrap pin"
                    }
                    resolvedGenesisDigest = pinnedGenesis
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

                val (parsedTrust, finalTeardownAt) = fromCanonicalProjectionPayload(
                    root = payloadObj,
                    expectedRunId = runId,
                    expectedBootstrapDigest = resolvedBootstrapDigest,
                    knownStatusRoots = knownStatusRoots,
                    crlBytes = documentSignerCrlDer,
                    plannedTeardown = plannedTeardown,
                    genesisDigest = resolvedGenesisDigest,
                )
                resolvedBootstrapDigest = parsedTrust.bootstrapDigest

                val effectiveTeardown = finalTeardownAt ?: plannedTeardown
                val isFinalTeardown = finalTeardownAt != null
                if (isFinalTeardown) {
                    require(isHead) { "Final teardown trust projection must be the terminal chain head" }
                    require(issuedAt == finalTeardownAt) { "Final teardown issued_at must equal teardown_at" }
                    if (plannedTeardown != null) {
                        require(finalTeardownAt == plannedTeardown) { "Final teardown_at disagrees with planned teardown" }
                    }
                } else if (plannedTeardown != null) {
                    require(issuedAt.isBefore(plannedTeardown)) {
                        "Ordinary trust projection issued at or after planned teardown"
                    }
                }
                val expectedExpiresAt = if (isFinalTeardown) {
                    issuedAt.plusSeconds(FINAL_TEARDOWN_PROJECTION_LIFETIME_SECONDS)
                } else {
                    issuedAt.plusSeconds(ORDINARY_PROJECTION_LIFETIME_SECONDS)
                }
                require(expiresAt == expectedExpiresAt) {
                    "Trust projection validity window does not match profile contract"
                }

                if (signer.state == "NEXT") {
                    // trust_projection_rotation_exception: NEXT may sign the atomic cutover successor ONLY if it became CURRENT in this projection.
                    val promoted = parsedTrust.trustProjectionSigners.firstOrNull { it.kid == signer.kid }
                    require(promoted != null && promoted.state == "CURRENT") {
                        "NEXT trust-projection-signer did not become CURRENT at cutover"
                    }
                }
                val headSignerRow = parsedTrust.trustProjectionSigners.firstOrNull { it.kid == signer.kid }
                require(headSignerRow != null && headSignerRow.state == "CURRENT") {
                    "Signing trust-projection-signer must be CURRENT in its published key_history"
                }
                activeSigners = parsedTrust.trustProjectionSigners.associateBy(TrustProjectionSigner::kid)

                previousHead = TrustProjectionHead(sequence, compactDigest, issuedAt, expiresAt, resolvedBootstrapDigest)
                latestTrust = parsedTrust
            }

            val finalHead = checkNotNull(previousHead)
            if (!allowExpiredHead) {
                require(now.isBefore(finalHead.expiresAt)) { "Trust projection head has expired" }
            }
            return SignedTrustProjection(finalHead, checkNotNull(latestTrust))
        }

        fun fromRelease(encoded: String, crlBytes: ByteArray): PoaVerifierTrust {
            val root = CanonicalJson.parse(encoded.toByteArray(Charsets.UTF_8), "verifier trust") as JsonObject
            val runId = (root.values.getValue("run_id") as JsonString).value
            require((root.values.getValue("profile_id") as JsonString).value == PROFILE)
            val teardown = (root.values["planned_teardown"] as? JsonString)?.value?.let(Instant::parse)
            return fromReleaseObject(root, runId, crlBytes, teardown)
        }

        private fun fromCanonicalProjectionPayload(
            root: JsonObject,
            expectedRunId: String,
            expectedBootstrapDigest: String?,
            knownStatusRoots: List<X509Certificate>,
            crlBytes: ByteArray?,
            plannedTeardown: Instant?,
            genesisDigest: String?,
        ): Pair<PoaVerifierTrust, Instant?> {
            require(root.values.keys == CANONICAL_PROJECTION_PAYLOAD_FIELDS) {
                "PROJECTION_TRUST payload must contain exact canonical 7-field schema"
            }
            fun JsonObject.reqStr(name: String) = (values[name] as? JsonString)?.value
                ?: throw IllegalArgumentException("Missing string $name")
            fun JsonObject.reqNum(name: String) = (values[name] as? JsonNumber)?.value
                ?: throw IllegalArgumentException("Missing integer $name")

            require(root.reqNum("schema_version") == 1L) { "Unsupported PROJECTION_TRUST schema_version" }
            require(root.reqStr("profile_id") == PROFILE) { "PROJECTION_TRUST payload profile_id mismatch" }
            require(root.reqStr("run_id") == expectedRunId) { "PROJECTION_TRUST payload run_id mismatch" }
            val bootstrapDigest = root.reqStr("bootstrap_digest")
            require(HEX_64.matches(bootstrapDigest)) { "Invalid bootstrap_digest" }
            if (expectedBootstrapDigest != null) {
                require(bootstrapDigest == expectedBootstrapDigest) { "PROJECTION_TRUST bootstrap_digest changed" }
            }

            val finalTeardownAt = when (val finalPub = root.values.getValue("final_teardown_publication")) {
                is JsonString -> {
                    require(finalPub.value == "NONE") { "Invalid final_teardown_publication literal" }
                    null
                }
                is JsonObject -> {
                    require(finalPub.values.keys == FINAL_TEARDOWN_PUBLICATION_FIELDS) {
                        "final_teardown_publication fields mismatch"
                    }
                    val teardownAt = Instant.parse(finalPub.reqStr("teardown_at"))
                    require(HEX_64.matches(finalPub.reqStr("final_pid_status_snapshot_digest")))
                    require(HEX_64.matches(finalPub.reqStr("final_trusted_time_anchor_digest")))
                    val listDigests = (finalPub.values["final_status_list_digests"] as? JsonArray)?.values
                        ?: throw IllegalArgumentException("final_status_list_digests must be an array")
                    for (entry in listDigests) {
                        val row = entry as? JsonObject ?: throw IllegalArgumentException("Invalid final status digest row")
                        require(row.values.keys == FINAL_STATUS_LIST_DIGEST_FIELDS)
                        require(row.reqStr("status_type").isNotBlank() && row.reqStr("list_uri").isNotBlank())
                        require(HEX_64.matches(row.reqStr("compact_jwt_sha256")))
                    }
                    teardownAt
                }
                else -> throw IllegalArgumentException("Invalid final_teardown_publication value")
            }

            val trustDomainsRaw = (root.values["trust_domains"] as? JsonArray)?.values
                ?: throw IllegalArgumentException("trust_domains must be an array")
            require(trustDomainsRaw.isNotEmpty()) { "trust_domains must not be empty" }
            val seenDomains = HashSet<String>()
            var statusDomain: JsonObject? = null
            for (entry in trustDomainsRaw) {
                val domain = entry as? JsonObject ?: throw IllegalArgumentException("trust_domains entry must be an object")
                require(domain.values.keys == TRUST_DOMAIN_ROW_FIELDS) { "trust_domain row fields mismatch" }
                val domainId = domain.reqStr("trust_domain_id")
                require(seenDomains.add(domainId)) { "Duplicate trust_domain_id: $domainId" }
                require(HEX_64.matches(domain.reqStr("root_der_sha256")))
                require(HEX_64.matches(domain.reqStr("root_spki_sha256")))
                val purposes = (domain.values["purposes"] as? JsonArray)?.values
                    ?: throw IllegalArgumentException("trust_domain purposes must be an array")
                require(purposes.isNotEmpty() && purposes.all { it is JsonString && it.value.isNotBlank() })
                val leaves = (domain.values["leaf_records"] as? JsonArray)?.values
                    ?: throw IllegalArgumentException("trust_domain leaf_records must be an array")
                for (leafEntry in leaves) {
                    val leafRow = leafEntry as? JsonObject ?: throw IllegalArgumentException("leaf_record must be an object")
                    require(leafRow.values.keys == LEAF_RECORD_FIELDS) { "leaf_record fields mismatch" }
                    require(HEX_64.matches(leafRow.reqStr("leaf_der_sha256")))
                    require(HEX_64.matches(leafRow.reqStr("leaf_spki_sha256")))
                    require(leafRow.reqStr("issuer_root_der_sha256") == domain.reqStr("root_der_sha256"))
                    Instant.parse(leafRow.reqStr("not_before"))
                    Instant.parse(leafRow.reqStr("not_after"))
                }
                Instant.parse(domain.reqStr("valid_from"))
                Instant.parse(domain.reqStr("valid_until"))
                if (domainId == "TOKEN_STATUS_LISTS") {
                    statusDomain = domain
                }
            }
            val tokenStatusDomain = statusDomain
                ?: throw IllegalArgumentException("PROJECTION_TRUST trust_domains missing TOKEN_STATUS_LISTS")
            require(
                tokenStatusDomain.reqStr("root_artifact_id") == "ROOT_TOKEN_STATUS_LIST_CA_CERTIFICATE" &&
                    tokenStatusDomain.reqStr("root_logical_key_id") == "status-root-ca" &&
                    tokenStatusDomain.reqStr("status") == "CURRENT",
            ) { "TOKEN_STATUS_LISTS trust domain root metadata mismatch" }
            val expectedStatusRootDer = tokenStatusDomain.reqStr("root_der_sha256")
            val expectedStatusRootSpki = tokenStatusDomain.reqStr("root_spki_sha256")
            val expectedStatusRootKid = tokenStatusDomain.reqStr("root_key_version_id")
            val expectedStatusValidFrom = Instant.parse(tokenStatusDomain.reqStr("valid_from"))
            val expectedStatusValidUntil = Instant.parse(tokenStatusDomain.reqStr("valid_until"))
            val matchedStatusRoot = knownStatusRoots.singleOrNull { cert ->
                val derHex = digest(cert.encoded).hex()
                val spkiHex = digest(cert.publicKey.encoded).hex()
                derHex == expectedStatusRootDer &&
                    spkiHex == expectedStatusRootSpki &&
                    keyVersion("status-root-ca", cert.publicKey.encoded) == expectedStatusRootKid &&
                    cert.notBefore.toInstant() == expectedStatusValidFrom &&
                    cert.notAfter.toInstant() == expectedStatusValidUntil &&
                    cert.basicConstraints >= 0 &&
                    cert.keyUsage?.getOrNull(5) == true
            } ?: throw IllegalArgumentException("TOKEN_STATUS_LISTS root does not match any provisioned status root certificate")

            val keyHistoryRaw = (root.values["key_history"] as? JsonArray)?.values
                ?: throw IllegalArgumentException("key_history must be an array")
            val seenKeyVersions = HashSet<String>()
            val history = ArrayList<Signer>()
            val projectionSigners = ArrayList<TrustProjectionSigner>()
            val timeSigners = ArrayList<TrustedTimeSigner>()
            for (raw in keyHistoryRaw) {
                val row = raw as? JsonObject ?: throw IllegalArgumentException("key_history row must be an object")
                require(row.values.keys == KEY_HISTORY_ROW_FIELDS) { "key_history row fields mismatch" }
                val logicalId = row.reqStr("logical_key_id")
                val kid = row.reqStr("key_version_id")
                require(seenKeyVersions.add(kid)) { "Duplicate key_version_id in key_history: $kid" }
                val spkiDigest = row.reqStr("spki_sha256")
                require(HEX_64.matches(spkiDigest)) { "Invalid spki_sha256 in key_history" }
                val certDigest = row.reqStr("certificate_der_sha256")
                require(certDigest == "NONE" || HEX_64.matches(certDigest)) { "Invalid certificate_der_sha256" }
                val state = row.reqStr("state")
                val signingNotBefore = Instant.parse(row.reqStr("signing_not_before"))
                val signingNotAfter = Instant.parse(row.reqStr("signing_not_after"))
                Instant.parse(row.reqStr("valid_from"))
                Instant.parse(row.reqStr("valid_until"))
                require(row.reqNum("activation_sequence") >= 1L)
                val artifactIds = (row.values["artifact_ids"] as? JsonArray)?.values
                    ?: throw IllegalArgumentException("key_history artifact_ids must be an array")
                require(artifactIds.isNotEmpty() && artifactIds.all { it is JsonString && it.value.isNotBlank() })

                when (logicalId) {
                    STATUS_SIGNER, DOCUMENT_SIGNER -> {
                        val pubKey = parseAuthenticatedP256PublicJwk(row, logicalId, kid, spkiDigest)
                        require(HEX_64.matches(certDigest)) { "$logicalId must bind certificate_der_sha256" }
                        history += Signer(
                            logicalId = logicalId,
                            kid = kid,
                            certificateDigest = certDigest,
                            spkiDigest = digest(pubKey.encoded).hex(),
                            state = state,
                            signingNotBefore = signingNotBefore,
                            signingNotAfter = signingNotAfter,
                        )
                    }
                    TRUST_PROJECTION_SIGNER -> {
                        val pubKey = parseAuthenticatedP256PublicJwk(row, logicalId, kid, spkiDigest)
                        projectionSigners += TrustProjectionSigner(
                            kid = kid,
                            publicKey = pubKey,
                            state = state,
                            signingNotBefore = signingNotBefore,
                            signingNotAfter = signingNotAfter,
                        )
                    }
                    TRUSTED_TIME_SIGNER -> {
                        val pubKey = parseAuthenticatedP256PublicJwk(row, logicalId, kid, spkiDigest)
                        timeSigners += TrustedTimeSigner(
                            publicKey = pubKey,
                            state = state,
                            signingNotBefore = signingNotBefore,
                            signingNotAfter = signingNotAfter,
                            kid = kid,
                        )
                    }
                }
            }
            require(projectionSigners.isNotEmpty()) { "PROJECTION_TRUST key_history missing trust-projection-signer" }

            val crl = crlBytes?.let { bytes ->
                (CertificateFactory.getInstance("X.509").generateCRL(bytes.inputStream()) as X509CRL).also {
                    require(it.encoded.contentEquals(bytes))
                }
            }
            val trust = PoaVerifierTrust(
                runId = expectedRunId,
                statusIssuer = CANONICAL_STATUS_ISSUER,
                statusRoots = listOf(matchedStatusRoot),
                signingHistory = history,
                documentSignerCrl = crl,
                plannedTeardown = finalTeardownAt ?: plannedTeardown,
                trustProjectionSigners = projectionSigners,
                trustedTimeSigners = timeSigners,
                initialTrustProjectionDigest = genesisDigest,
                bootstrapDigest = bootstrapDigest,
            )
            return trust to finalTeardownAt
        }

        data class PersistedProjectionCheckpoint(
            val headJws: String,
            val genesisDigest: String?,
            val head: TrustProjectionHead,
            val projectionSigners: List<TrustProjectionSigner>,
        )

        data class DecodedAtomicEpochState(
            val projectionChain: List<String>,
            val persistedHead: PersistedProjectionCheckpoint?,
            val documentSignerCrlDer: ByteArray?,
            val statusBundleText: String?,
        )

        /**
         * Cryptographically re-verifies a single O(1) persisted `PROJECTION_TRUST` head JWS on
         * startup against the pinned genesis digest and authorized trust-projection signers without
         * retaining historical chain links on disk.
         */
        fun reloadPersistedTrustProjectionHead(
            persisted: PersistedProjectionCheckpoint,
            packagedSigners: List<TrustProjectionSigner>,
            knownStatusRoots: List<X509Certificate>,
            now: Instant,
            expectedGenesisDigest: String? = null,
            expectedRunId: String? = null,
            expectedBootstrapDigest: String? = null,
            plannedTeardown: Instant? = null,
            documentSignerCrlDer: ByteArray? = null,
            allowExpiredHead: Boolean = true,
        ): SignedTrustProjection {
            val compact = persisted.headJws.trim()
            val compactDigest = digest(compact.toByteArray(Charsets.US_ASCII)).hex()
            require(compactDigest == persisted.head.digest) {
                "Persisted trust projection head digest mismatch"
            }
            if (expectedGenesisDigest != null) {
                require(HEX_64.matches(expectedGenesisDigest)) { "Invalid expected genesis digest" }
                require(persisted.genesisDigest == expectedGenesisDigest) {
                    "Persisted trust projection genesis digest mismatch"
                }
            }
            if (persisted.head.sequence == 0L) {
                return importTrustProjectionChain(
                    chain = listOf(compact),
                    trustedSigners = packagedSigners,
                    knownStatusRoots = knownStatusRoots,
                    now = now,
                    expectedGenesisDigest = expectedGenesisDigest ?: persisted.genesisDigest,
                    priorHead = null,
                    expectedRunId = expectedRunId,
                    expectedBootstrapDigest = expectedBootstrapDigest,
                    plannedTeardown = plannedTeardown,
                    documentSignerCrlDer = documentSignerCrlDer,
                    allowExpiredHead = allowExpiredHead,
                )
            }
            val mergedSigners = linkedMapOf<String, TrustProjectionSigner>()
            for (s in packagedSigners) mergedSigners[s.kid] = s
            for (s in persisted.projectionSigners) mergedSigners[s.kid] = s
            return importTrustProjectionChain(
                chain = listOf(compact),
                trustedSigners = mergedSigners.values.toList(),
                knownStatusRoots = knownStatusRoots,
                now = now,
                expectedGenesisDigest = expectedGenesisDigest ?: persisted.genesisDigest,
                priorHead = persisted.head,
                expectedRunId = expectedRunId,
                expectedBootstrapDigest = expectedBootstrapDigest ?: persisted.head.bootstrapDigest,
                plannedTeardown = plannedTeardown,
                documentSignerCrlDer = documentSignerCrlDer,
                allowExpiredHead = allowExpiredHead,
            )
        }

        /** Encodes O(1) verified trust projection head checkpoint, CRL, and status bundle for single-file atomic persistence. */
        fun encodeAtomicEpochState(
            persistedHead: PersistedProjectionCheckpoint? = null,
            projectionChain: List<String> = emptyList(),
            documentSignerCrlDer: ByteArray? = null,
            statusBundleText: String? = null,
        ): String {
            val fields = linkedMapOf<String, JsonValue>()
            if (persistedHead != null) {
                val checkpoint = linkedMapOf<String, JsonValue>(
                    "digest" to JsonString(persistedHead.head.digest),
                    "expires_at" to JsonString(persistedHead.head.expiresAt.toString()),
                    "issued_at" to JsonString(persistedHead.head.issuedAt.toString()),
                    "sequence" to JsonNumber(persistedHead.head.sequence),
                )
                persistedHead.genesisDigest?.let { checkpoint["genesis_digest"] = JsonString(it) }
                persistedHead.head.bootstrapDigest?.let { checkpoint["bootstrap_digest"] = JsonString(it) }
                if (persistedHead.projectionSigners.isNotEmpty()) {
                    val b64 = Base64.getEncoder()
                    checkpoint["projection_signers"] = JsonArray(
                        persistedHead.projectionSigners.map { signer ->
                            JsonObject(
                                linkedMapOf(
                                    "kid" to JsonString(signer.kid),
                                    "signing_not_after" to JsonString(signer.signingNotAfter.toString()),
                                    "signing_not_before" to JsonString(signer.signingNotBefore.toString()),
                                    "spki_b64" to JsonString(b64.encodeToString(signer.publicKey.encoded)),
                                    "state" to JsonString(signer.state),
                                ),
                            )
                        },
                    )
                }
                fields["head_jws"] = JsonString(persistedHead.headJws.trim())
                fields["projection_checkpoint"] = JsonObject(checkpoint)
            } else if (projectionChain.isNotEmpty()) {
                fields["projection_chain"] = JsonArray(projectionChain.map(::JsonString))
            }
            if (documentSignerCrlDer != null && documentSignerCrlDer.isNotEmpty()) {
                fields["document_signer_crl_b64"] = JsonString(Base64.getEncoder().encodeToString(documentSignerCrlDer))
            }
            if (statusBundleText != null) {
                fields["status_bundle"] = JsonString(statusBundleText)
            }
            return CanonicalJson.encode(JsonObject(fields)).toString(Charsets.UTF_8)
        }

        /** Decodes a persisted single-file atomic epoch state, or returns null when absent/corrupt. */
        fun decodeAtomicEpochState(raw: String): DecodedAtomicEpochState? {
            val obj = runCatching {
                CanonicalJson.parse(raw.toByteArray(Charsets.UTF_8), "verifier epoch state") as? JsonObject
            }.getOrNull() ?: return null
            val chain = (obj.values["projection_chain"] as? JsonArray)?.values
                ?.mapNotNull { (it as? JsonString)?.value?.trim()?.takeIf(String::isNotEmpty) }
                .orEmpty()
            val headJws = (obj.values["head_jws"] as? JsonString)?.value?.trim()?.takeIf(String::isNotEmpty)
            val checkpointObj = obj.values["projection_checkpoint"] as? JsonObject
            val persistedHead = if (headJws != null && checkpointObj != null) {
                runCatching {
                    val seq = (checkpointObj.values["sequence"] as JsonNumber).value
                    val digest = (checkpointObj.values["digest"] as JsonString).value
                    val issuedAt = Instant.parse((checkpointObj.values["issued_at"] as JsonString).value)
                    val expiresAt = Instant.parse((checkpointObj.values["expires_at"] as JsonString).value)
                    val genesisDigest = (checkpointObj.values["genesis_digest"] as? JsonString)?.value
                    val bootstrapDigest = (checkpointObj.values["bootstrap_digest"] as? JsonString)?.value
                    val signers = (checkpointObj.values["projection_signers"] as? JsonArray)?.values.orEmpty().map { entry ->
                        val row = entry as JsonObject
                        val spki = Base64.getDecoder().decode((row.values["spki_b64"] as JsonString).value)
                        val pubKey = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(spki))
                        TrustProjectionSigner(
                            kid = (row.values["kid"] as JsonString).value,
                            publicKey = pubKey,
                            state = (row.values["state"] as JsonString).value,
                            signingNotBefore = Instant.parse((row.values["signing_not_before"] as JsonString).value),
                            signingNotAfter = Instant.parse((row.values["signing_not_after"] as JsonString).value),
                        )
                    }
                    PersistedProjectionCheckpoint(
                        headJws = headJws,
                        genesisDigest = genesisDigest,
                        head = TrustProjectionHead(seq, digest, issuedAt, expiresAt, bootstrapDigest),
                        projectionSigners = signers,
                    )
                }.getOrNull()
            } else {
                null
            }
            val crlBytes = (obj.values["document_signer_crl_b64"] as? JsonString)?.value?.let {
                runCatching { Base64.getDecoder().decode(it) }.getOrNull()
            }
            val statusBundle = (obj.values["status_bundle"] as? JsonString)?.value?.takeIf(String::isNotBlank)
            return DecodedAtomicEpochState(chain, persistedHead, crlBytes, statusBundle)
        }

        private fun parseAuthenticatedP256PublicJwk(
            row: JsonObject,
            logicalId: String,
            expectedKid: String,
            expectedSpkiSha256: String,
        ): ECPublicKey {
            val jwk = row.values["public_jwk"] as? JsonObject
                ?: throw IllegalArgumentException("key_history row missing public_jwk object")
            require(jwk.values.keys == setOf("kty", "crv", "x", "y")) { "public_jwk fields mismatch" }
            require((jwk.values["kty"] as? JsonString)?.value == "EC") { "public_jwk kty must be EC" }
            require((jwk.values["crv"] as? JsonString)?.value == "P-256") { "public_jwk crv must be P-256" }
            val decoder = Base64.getUrlDecoder()
            val encoder = Base64.getUrlEncoder().withoutPadding()
            fun coordinate(name: String): BigInteger {
                val raw = (jwk.values[name] as? JsonString)?.value
                    ?: throw IllegalArgumentException("public_jwk missing $name")
                val bytes = decoder.decode(raw)
                require(bytes.size == 32 && encoder.encodeToString(bytes) == raw) {
                    "public_jwk $name must be canonical 32-byte base64url"
                }
                return BigInteger(1, bytes)
            }
            val params = AlgorithmParameters.getInstance("EC").apply { init(ECGenParameterSpec("secp256r1")) }
            val spec = ECPublicKeySpec(
                ECPoint(coordinate("x"), coordinate("y")),
                params.getParameterSpec(ECParameterSpec::class.java),
            )
            val key = KeyFactory.getInstance("EC").generatePublic(spec) as ECPublicKey
            X509Certificates.requireP256(key)
            require(digest(key.encoded).hex() == expectedSpkiSha256) {
                "public_jwk SPKI SHA-256 does not match spki_sha256"
            }
            require(keyVersion(logicalId, key.encoded) == expectedKid) {
                "public_jwk derived key_version_id does not match row key_version_id"
            }
            return key
        }

        private fun fromReleaseObject(
            root: JsonObject,
            runId: String,
            crlBytes: ByteArray?,
            plannedTeardown: Instant?,
        ): PoaVerifierTrust {
            fun JsonObject.string(name: String) = (values.getValue(name) as JsonString).value
            val keyHistoryRaw = (root.values.getValue("key_history") as JsonArray).values
            val history = ArrayList<Signer>()
            val projectionSigners = ArrayList<TrustProjectionSigner>()
            val timeSigners = ArrayList<TrustedTimeSigner>()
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
                        val kid = row.string("key_version_id")
                        val pubKey: PublicKey? = if (row.values["public_jwk"] is JsonObject) {
                            parseAuthenticatedP256PublicJwk(row, logicalId, kid, row.string("spki_sha256"))
                        } else {
                            val spkiB64 = (row.values["spki_der"] as? JsonString)?.value
                                ?: (row.values["signer_spki"] as? JsonString)?.value
                            spkiB64?.let {
                                KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(Base64.getDecoder().decode(it)))
                            }
                        }
                        if (pubKey != null) {
                            projectionSigners += TrustProjectionSigner(
                                kid = kid,
                                publicKey = pubKey,
                                state = row.string("state"),
                                signingNotBefore = Instant.parse(row.string("signing_not_before")),
                                signingNotAfter = Instant.parse(row.string("signing_not_after")),
                            )
                        }
                    }
                    TRUSTED_TIME_SIGNER -> {
                        val kid = row.string("key_version_id")
                        val pubKey: ECPublicKey? = if (row.values["public_jwk"] is JsonObject) {
                            parseAuthenticatedP256PublicJwk(row, logicalId, kid, row.string("spki_sha256"))
                        } else {
                            val spkiB64 = (row.values["spki_der"] as? JsonString)?.value
                                ?: (row.values["signer_spki"] as? JsonString)?.value
                            spkiB64?.let {
                                KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(Base64.getDecoder().decode(it))) as ECPublicKey
                            }
                        }
                        if (pubKey != null) {
                            timeSigners += TrustedTimeSigner(
                                publicKey = pubKey,
                                state = row.string("state"),
                                signingNotBefore = Instant.parse(row.string("signing_not_before")),
                                signingNotAfter = Instant.parse(row.string("signing_not_after")),
                                kid = kid,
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
            val genesisDigest = (root.values["initial_trust_projection_jws_sha256"] as? JsonString)?.value
                ?: (root.values["genesis_sha256"] as? JsonString)?.value
            val bootDigest = (root.values["bootstrap_digest"] as? JsonString)?.value
            return PoaVerifierTrust(
                runId = runId,
                statusIssuer = (root.values["status_issuer"] as? JsonString)?.value ?: CANONICAL_STATUS_ISSUER,
                statusRoots = roots,
                signingHistory = history,
                documentSignerCrl = crl,
                plannedTeardown = plannedTeardown,
                trustProjectionSigners = projectionSigners,
                trustedTimeSigners = timeSigners,
                initialTrustProjectionDigest = genesisDigest,
                bootstrapDigest = bootDigest,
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
