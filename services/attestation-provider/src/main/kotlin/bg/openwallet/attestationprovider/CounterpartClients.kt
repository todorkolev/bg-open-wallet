package bg.openwallet.attestationprovider

import tools.jackson.databind.node.ArrayNode
import tools.jackson.databind.node.ObjectNode
import java.io.IOException
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.file.Files
import java.nio.file.Path
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.time.Duration
import java.time.Instant
import java.util.Base64

private const val MAX_COUNTERPART_RESPONSE_BYTES = 256 * 1024L

internal fun configuredUpstreamStatusResolver(
    environment: Map<String, String>,
    runId: String,
): UpstreamStatusResolver {
    val names = listOf(
        "BGOW_ATTEST_STATUS_ROOT_CERTIFICATE_DER",
        "BGOW_ATTEST_WIA_STATUS_SIGNER_SPKI_SHA256",
        "BGOW_ATTEST_KA_STATUS_SIGNER_SPKI_SHA256",
        "BGOW_ATTEST_WIA_STATUS_PROJECTION_FILE",
        "BGOW_ATTEST_KA_STATUS_PROJECTION_FILE",
    )
    if (names.none { environment[it] != null }) return UnavailableUpstreamStatusResolver
    fun required(name: String): String = environment[name]?.takeIf(String::isNotBlank)
        ?: throw IllegalArgumentException("required upstream status environment variable is missing: $name")
    fun spkis(name: String): Set<String> = required(name).split(',').map(String::trim).filter(String::isNotEmpty).toSet()

    val rootBytes = Base64.getDecoder().decode(required("BGOW_ATTEST_STATUS_ROOT_CERTIFICATE_DER"))
    val rootCert = CertificateFactory.getInstance("X.509")
        .generateCertificate(rootBytes.inputStream()) as X509Certificate
    require(rootCert.encoded.contentEquals(rootBytes)) { "BGOW_ATTEST_STATUS_ROOT_CERTIFICATE_DER must be DER-encoded" }

    val wiaInitialUri = CanonicalAttestationProfile.wiaStatusUriTemplate
        .replace("{run_id}", runId).replace("{list_id}", "list-1")
    val kaInitialUri = CanonicalAttestationProfile.kaStatusUriTemplate
        .replace("{run_id}", runId).replace("{list_id}", "list-1")
    val paths = mapOf(
        UpstreamStatusRole.WIA to (wiaInitialUri to Path.of(required("BGOW_ATTEST_WIA_STATUS_PROJECTION_FILE"))),
        UpstreamStatusRole.KA to (kaInitialUri to Path.of(required("BGOW_ATTEST_KA_STATUS_PROJECTION_FILE"))),
    )
    return SignedUpstreamStatusResolver(
        issuerCertificate = rootCert,
        admittedWiaStatusSignerSpkiSha256 = spkis("BGOW_ATTEST_WIA_STATUS_SIGNER_SPKI_SHA256"),
        admittedKaStatusSignerSpkiSha256 = spkis("BGOW_ATTEST_KA_STATUS_SIGNER_SPKI_SHA256"),
    ) { role, uri ->
        val (initialUri, initialPath) = paths.getValue(role)
        readUpstreamStatusProjection(role, uri, runId, initialUri, initialPath)
    }
}

internal fun readUpstreamStatusProjection(
    role: UpstreamStatusRole,
    uri: String,
    runId: String,
    initialUri: String,
    initialPath: Path,
): String? {
    val template = when (role) {
        UpstreamStatusRole.WIA -> CanonicalAttestationProfile.wiaStatusUriTemplate
        UpstreamStatusRole.KA -> CanonicalAttestationProfile.kaStatusUriTemplate
    }
    if (!CanonicalAttestationProfile.statusUriMatches(template, runId, uri)) {
        throw ProtocolFailure(FailureReason.WRONG_BODY)
    }
    val path = if (uri == initialUri) initialPath else {
        val digest = sha256Hex(uri.toByteArray(Charsets.UTF_8))
        initialPath.resolveSibling("${role.name.lowercase()}-$digest.jwt")
    }
    return try {
        Files.newInputStream(path).use { stream ->
            val bytes = stream.readNBytes(MAX_UPSTREAM_STATUS_JWT_BYTES + 1)
            if (bytes.size > MAX_UPSTREAM_STATUS_JWT_BYTES) throw ProtocolFailure(FailureReason.WRONG_BODY)
            bytes.toString(Charsets.US_ASCII).trimEnd('\r', '\n')
        }
    } catch (_: IOException) {
        null
    }
}

internal fun configuredStatusLifecycle(
    environment: Map<String, String>,
    httpClient: HttpClient? = null,
): StatusLifecycleCounterpart {
    val rawUrl = environment["BGOW_ATTEST_STATUS_LIFECYCLE_URL"]
    val bearerToken = environment["BGOW_ATTEST_STATUS_LIFECYCLE_BEARER_TOKEN"]?.takeIf(String::isNotBlank)
    if (rawUrl == null && bearerToken == null) return UnavailableStatusLifecycle
    val base = requireHttpsUri(rawUrl, "BGOW_ATTEST_STATUS_LIFECYCLE_URL")
    return HttpStatusLifecycleCounterpart(base, bearerToken, counterpartClient(httpClient))
}

internal fun configuredEpochTerminalizer(
    environment: Map<String, String>,
    httpClient: HttpClient? = null,
): EpochTerminalizer {
    val rawPidUrl = environment["BGOW_ATTEST_PID_TERMINALIZATION_URL"]
    val rawWalletUrl = environment["BGOW_ATTEST_WALLET_TERMINALIZATION_URL"]
    val bearerToken = environment["BGOW_ATTEST_TERMINALIZATION_BEARER_TOKEN"]?.takeIf(String::isNotBlank)
    if (rawPidUrl == null && rawWalletUrl == null && bearerToken == null) return UnavailableEpochTerminalizer
    val pidUri = requireHttpsUri(rawPidUrl, "BGOW_ATTEST_PID_TERMINALIZATION_URL")
    val walletUri = requireHttpsUri(rawWalletUrl, "BGOW_ATTEST_WALLET_TERMINALIZATION_URL")
    return HttpEpochTerminalizer(pidUri, walletUri, bearerToken, counterpartClient(httpClient))
}

private fun requireHttpsUri(raw: String?, envName: String): URI {
    val value = raw?.takeIf(String::isNotBlank)
        ?: throw IllegalArgumentException("required counterpart URL is missing: $envName")
    val uri = try {
        URI(value)
    } catch (failure: java.net.URISyntaxException) {
        throw IllegalArgumentException("$envName must be a plain HTTPS URI without credentials, query, or fragment", failure)
    }
    require(uri.scheme == "https" && hasValidUriAuthority(uri) &&
        uri.rawQuery == null && uri.rawFragment == null) {
        "$envName must be a plain HTTPS URI without credentials, query, or fragment"
    }
    return uri
}

private fun counterpartClient(override: HttpClient?): HttpClient {
    val client = override ?: HttpClient.newBuilder()
        .connectTimeout(Duration.ofSeconds(3))
        .version(HttpClient.Version.HTTP_1_1)
        .followRedirects(HttpClient.Redirect.NEVER)
        .build()
    require(client.followRedirects() == HttpClient.Redirect.NEVER) {
        "counterpart HTTP client must not follow redirects"
    }
    return client
}

private fun postJson(
    client: HttpClient,
    uri: URI,
    bearerToken: String?,
    payload: ObjectNode,
): ObjectNode {
    val builder = HttpRequest.newBuilder(uri)
        .timeout(Duration.ofSeconds(5))
        .version(HttpClient.Version.HTTP_1_1)
        .header("Content-Type", "application/json")
        .header("Accept", "application/json")
        .POST(HttpRequest.BodyPublishers.ofByteArray(Jcs.encode(payload)))
    if (bearerToken != null) builder.header("Authorization", "Bearer $bearerToken")
    val response = try {
        client.send(builder.build()) {
            HttpResponse.BodySubscribers.limiting(HttpResponse.BodySubscribers.ofByteArray(), MAX_COUNTERPART_RESPONSE_BYTES)
        }
    } catch (_: IOException) {
        throw ProtocolFailure(FailureReason.STATUS_UNAVAILABLE)
    } catch (_: InterruptedException) {
        Thread.currentThread().interrupt()
        throw ProtocolFailure(FailureReason.STATUS_UNAVAILABLE)
    }
    if (response.statusCode() != 200 || response.body().isEmpty()) {
        throw ProtocolFailure(FailureReason.STATUS_UNAVAILABLE)
    }
    return try {
        JSON.readTree(response.body()) as? ObjectNode ?: throw ProtocolFailure(FailureReason.STATUS_UNAVAILABLE)
    } catch (failure: ProtocolFailure) {
        throw failure
    } catch (_: Exception) {
        throw ProtocolFailure(FailureReason.STATUS_UNAVAILABLE)
    }
}

private fun resolveSubpath(base: URI, suffix: String): URI {
    val normalized = base.toString().trimEnd('/')
    return URI("$normalized/$suffix")
}

internal class HttpStatusLifecycleCounterpart(
    private val baseUri: URI,
    private val bearerToken: String?,
    private val client: HttpClient,
) : StatusLifecycleCounterpart {
    override fun resolveWiaStatus(runId: String, wiaDigest: String): UpstreamStatus {
        val body = JSON.createObjectNode()
            .put("run_id", runId)
            .put("wia_sha256", wiaDigest)
        val response = postJson(client, resolveSubpath(baseUri, "wia-status"), bearerToken, body)
        if (response["status"]?.asString() == "REVOKED") throw RevokedWia()
        return try {
            UpstreamStatus(
                uri = response["uri"].requireText(FailureReason.STATUS_UNAVAILABLE),
                index = response["index"].requireInt(FailureReason.STATUS_UNAVAILABLE),
                expiresAt = response["expires_at"].requireEpochInstant(FailureReason.STATUS_UNAVAILABLE),
            )
        } catch (_: ProtocolFailure) {
            throw ProtocolFailure(FailureReason.STATUS_UNAVAILABLE)
        }
    }

    override fun findAllocationValidity(runId: String, associationId: String): Instant? {
        val body = JSON.createObjectNode().put("association_id", associationId).put("run_id", runId)
        val response = postJson(client, resolveSubpath(baseUri, "allocations/lookup"), bearerToken, body)
        val validity = response["valid_until"] ?: throw ProtocolFailure(FailureReason.STATUS_UNAVAILABLE)
        return if (validity.isNull) null else validity.requireEpochInstant(FailureReason.STATUS_UNAVAILABLE)
    }

    override fun findAllocationReferences(runId: String, associationId: String): List<StatusReference>? {
        val body = JSON.createObjectNode().put("association_id", associationId).put("run_id", runId)
        val response = postJson(client, resolveSubpath(baseUri, "allocations/lookup"), bearerToken, body)
        val rows = response["references"] as? ArrayNode ?: return null
        return try {
            (0 until rows.size()).map { i ->
                val row = rows[i] as? ObjectNode ?: throw ProtocolFailure(FailureReason.STATUS_UNAVAILABLE)
                StatusReference(
                    ordinal = row["credential_ordinal"].requireInt(FailureReason.STATUS_UNAVAILABLE),
                    uri = row["list_uri"].requireText(FailureReason.STATUS_UNAVAILABLE),
                    index = row["status_index"].requireInt(FailureReason.STATUS_UNAVAILABLE),
                    validUntil = row["credential_valid_until"].requireEpochInstant(FailureReason.STATUS_UNAVAILABLE),
                )
            }
        } catch (_: ProtocolFailure) {
            throw ProtocolFailure(FailureReason.STATUS_UNAVAILABLE)
        }
    }

    override fun allocate(runId: String, associationId: String, count: Int, validUntil: Instant): List<StatusReference> {
        val body = JSON.createObjectNode()
            .put("association_id", associationId)
            .put("count", count)
            .put("run_id", runId)
            .put("valid_until", validUntil.epochSecond)
        val response = postJson(client, resolveSubpath(baseUri, "allocate"), bearerToken, body)
        val rows = response["references"] as? ArrayNode ?: throw ProtocolFailure(FailureReason.STATUS_UNAVAILABLE)
        return try {
            (0 until rows.size()).map { i ->
                val row = rows[i] as? ObjectNode ?: throw ProtocolFailure(FailureReason.STATUS_UNAVAILABLE)
                StatusReference(
                    ordinal = row["credential_ordinal"].requireInt(FailureReason.STATUS_UNAVAILABLE),
                    uri = row["list_uri"].requireText(FailureReason.STATUS_UNAVAILABLE),
                    index = row["status_index"].requireInt(FailureReason.STATUS_UNAVAILABLE),
                    validUntil = row["credential_valid_until"].requireEpochInstant(FailureReason.STATUS_UNAVAILABLE),
                )
            }
        } catch (_: ProtocolFailure) {
            throw ProtocolFailure(FailureReason.STATUS_UNAVAILABLE)
        }
    }

    override fun prepareAssociation(association: StatusAssociation, prior: RetirementCommand?): String {
        val body = associationRequestBody(association, prior)
        val response = postJson(client, resolveSubpath(baseUri, "associations/prepare"), bearerToken, body)
        return try {
            response["retirement_authorization_receipt"].requireText(FailureReason.STATUS_UNAVAILABLE)
        } catch (_: ProtocolFailure) {
            throw ProtocolFailure(FailureReason.STATUS_UNAVAILABLE)
        }
    }

    override fun commitAssociation(
        association: StatusAssociation,
        prior: RetirementCommand?,
        preparedRetirementReceipt: String,
    ): StatusCommitEvidence {
        val body = associationRequestBody(association, prior)
            .put("retirement_authorization_receipt", preparedRetirementReceipt)
        val response = postJson(client, resolveSubpath(baseUri, "associations/commit"), bearerToken, body)
        return try {
            StatusCommitEvidence(
                commitDigest = response["commit_digest"].requireText(FailureReason.STATUS_UNAVAILABLE),
                committedAt = response["committed_at"].requireEpochInstant(FailureReason.STATUS_UNAVAILABLE),
                signature = ExactBytes(decodeBase64Url(response["signature"].requireText(FailureReason.STATUS_UNAVAILABLE))),
                retirementAuthorizationReceipt = response["retirement_authorization_receipt"].requireText(FailureReason.STATUS_UNAVAILABLE),
            )
        } catch (_: ProtocolFailure) {
            throw ProtocolFailure(FailureReason.STATUS_UNAVAILABLE)
        }
    }

    override fun retire(command: RetirementCommand): RetirementEvidence {
        val body = retirementNode(command)
        val response = postJson(client, resolveSubpath(baseUri, "retire"), bearerToken, body)
        return try {
            RetirementEvidence(
                commandDigest = response["command_digest"].requireText(FailureReason.STATUS_UNAVAILABLE),
                committedAt = response["committed_at"].requireEpochInstant(FailureReason.STATUS_UNAVAILABLE),
                signature = ExactBytes(decodeBase64Url(response["signature"].requireText(FailureReason.STATUS_UNAVAILABLE))),
            )
        } catch (_: ProtocolFailure) {
            throw ProtocolFailure(FailureReason.STATUS_UNAVAILABLE)
        }
    }

    private fun associationRequestBody(association: StatusAssociation, prior: RetirementCommand?): ObjectNode {
        val refs = JSON.createArrayNode()
        association.references.forEach { ref ->
            refs.add(JSON.createObjectNode()
                .put("credential_ordinal", ref.ordinal)
                .put("credential_valid_until", ref.validUntil.epochSecond)
                .put("list_uri", ref.uri)
                .put("status_index", ref.index))
        }
        val associationNode = JSON.createObjectNode()
            .put("association_id", association.associationId)
            .put("created_at", association.createdAt.epochSecond)
            .put("expires_at", association.expiresAt.epochSecond)
            .put("ka_status_exp", association.ka.expiresAt.epochSecond)
            .put("ka_status_index", association.ka.index)
            .put("ka_status_uri", association.ka.uri)
            .put("profile_id", association.profileId)
            .put("run_id", association.runId)
            .put("wia_status_exp", association.wia.expiresAt.epochSecond)
            .put("wia_status_index", association.wia.index)
            .put("wia_status_uri", association.wia.uri)
            .set("proof_of_age_status_references", refs)
        val root = JSON.createObjectNode().set("association", associationNode)
        if (prior != null) root.set("prior", retirementNode(prior))
        association.retirementBinding?.let { binding ->
            root.set("retirement_binding", JSON.createObjectNode().put("family_dpop_jkt", binding.familyDpopJkt)
                .put("successor_generation_id", binding.successorGenerationId))
        }
        return root
    }

    private fun retirementNode(command: RetirementCommand): ObjectNode {
        val refs = JSON.createArrayNode()
        command.references.forEach { ref ->
            refs.add(JSON.createObjectNode()
                .put("credential_ordinal", ref.ordinal)
                .put("credential_valid_until", ref.validUntil.epochSecond)
                .put("list_uri", ref.uri)
                .put("status_index", ref.index))
        }
        return JSON.createObjectNode()
            .put("generation_id", command.generationId)
            .put("run_id", command.runId)
            .set("references", refs)
    }
}

internal class HttpEpochTerminalizer(
    private val pidUri: URI,
    private val walletUri: URI,
    private val bearerToken: String?,
    private val client: HttpClient,
) : EpochTerminalizer {
    override fun terminalizePid(command: EpochTerminalizationCommand): EpochTerminalizationEvidence =
        send(pidUri, command)

    override fun invalidateWalletAttestations(command: EpochTerminalizationCommand): EpochTerminalizationEvidence =
        send(walletUri, command)

    private fun send(uri: URI, command: EpochTerminalizationCommand): EpochTerminalizationEvidence {
        val body = JSON.createObjectNode()
            .put("access_token_jti", command.accessTokenJti)
            .put("epoch_id", command.epochId)
            .put("grant_jti", command.grantJti)
            .put("ka_sha256", command.kaDigest)
            .put("profile_id", command.profileId)
            .put("run_id", command.runId)
            .put("wia_sha256", command.wiaDigest)
        val response = postJson(client, uri, bearerToken, body)
        return try {
            EpochTerminalizationEvidence(
                commandDigest = response["command_digest"].requireText(FailureReason.STATUS_UNAVAILABLE),
                committedAt = response["committed_at"].requireEpochInstant(FailureReason.STATUS_UNAVAILABLE),
                signature = ExactBytes(decodeBase64Url(response["signature"].requireText(FailureReason.STATUS_UNAVAILABLE))),
            )
        } catch (_: ProtocolFailure) {
            throw ProtocolFailure(FailureReason.STATUS_UNAVAILABLE)
        }
    }
}
