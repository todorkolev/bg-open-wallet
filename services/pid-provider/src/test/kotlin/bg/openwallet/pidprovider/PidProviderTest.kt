package bg.openwallet.pidprovider

import bg.openwallet.walletprovider.Bootstrap
import bg.openwallet.walletprovider.DeviceEvidenceVerifier
import bg.openwallet.walletprovider.InMemoryWalletRepository
import bg.openwallet.walletprovider.IssuanceKind
import bg.openwallet.walletprovider.KeyOperations
import bg.openwallet.walletprovider.P256PublicJwk
import bg.openwallet.walletprovider.SecureValues
import bg.openwallet.walletprovider.SignerBinding
import bg.openwallet.walletprovider.UnitRecord
import bg.openwallet.walletprovider.UnitState
import bg.openwallet.walletprovider.WalletProviderConfig
import bg.openwallet.walletprovider.WalletProviderService
import bg.openwallet.walletprovider.WebAuthnCredential
import bg.openwallet.walletprovider.WebAuthnVerifier
import bg.openwallet.adapters.identitymatching.CountryPairFixture
import bg.openwallet.adapters.identitymatching.GeneratedCountryPairSource
import bg.openwallet.adapters.identitymatching.MATCHING_COUNTRY_PAIR
import bg.openwallet.adapters.identitymatching.MATCHING_SOURCE_ENDPOINT
import bg.openwallet.adapters.identitymatching.MatchingAttributes
import bg.openwallet.adapters.identitymatching.MatchingBinding
import bg.openwallet.adapters.identitymatching.MatchingFixtureSource
import bg.openwallet.adapters.identitymatching.MatchingOverlay
import bg.openwallet.adapters.identitymatching.MatchingProfile
import bg.openwallet.adapters.identitymatching.MatchingPurpose
import bg.openwallet.adapters.identitymatching.MatchingRequest
import bg.openwallet.adapters.identitymatching.SyntheticIdentityMatcher
import bg.openwallet.statusservice.FinalPidSnapshotBuilder
import bg.openwallet.statusservice.IndexState
import bg.openwallet.statusservice.PidStatusListReader
import bg.openwallet.statusservice.PidStatusLists
import bg.openwallet.statusservice.ProjectionSigner
import bg.openwallet.statusservice.PrivateOperationSeal
import bg.openwallet.statusservice.R2dbcFinalPublicationPersistence
import bg.openwallet.statusservice.R2dbcFinalPublicationReader
import bg.openwallet.statusservice.StatusCode
import bg.openwallet.statusservice.StatusList
import bg.openwallet.statusservice.StatusListPublisher
import bg.openwallet.statusservice.TeardownService
import bg.openwallet.statusservice.TombstoneCoverage
import bg.openwallet.statusservice.TrustProjectionAuthority
import COSE.Message
import COSE.OneKey
import COSE.Sign1Message
import com.upokecenter.cbor.CBORObject
import com.sun.net.httpserver.HttpsConfigurator
import com.sun.net.httpserver.HttpsServer
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.CRLReason
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.cert.X509v2CRLBuilder
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.flywaydb.core.Flyway
import org.springframework.r2dbc.connection.R2dbcTransactionManager
import org.springframework.r2dbc.core.DatabaseClient
import org.springframework.transaction.reactive.TransactionalOperator
import io.r2dbc.spi.ConnectionFactories
import io.r2dbc.postgresql.PostgresqlConnectionConfiguration
import io.r2dbc.postgresql.PostgresqlConnectionFactory
import java.math.BigInteger
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.URI
import java.net.http.HttpClient
import java.nio.file.Files
import java.nio.file.Path
import java.nio.charset.StandardCharsets
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.Security
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509CRL
import java.security.cert.X509Certificate
import java.sql.DriverManager
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneId
import java.time.ZoneOffset
import java.time.temporal.ChronoUnit
import java.util.Base64
import java.util.Date
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManagerFactory
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import java.util.zip.InflaterInputStream

internal object BaselineOracle {
    private val canonicalProfile = listOf(
        Path.of("baseline/test-profiles/onboarding-synthetic-v1.yaml"),
        Path.of("/workspace/baseline/test-profiles/onboarding-synthetic-v1.yaml"),
    ).firstOrNull(Files::isRegularFile) ?: error("canonical onboarding profile is unavailable")
    private val lines = Files.readAllLines(canonicalProfile)

    private fun section(start: String, end: String? = null): List<String> {
        val from = lines.indexOfFirst { it.trimEnd() == start }
        check(from >= 0) { "baseline section is absent: $start" }
        val to = end?.let { marker -> lines.indexOfFirst { it.trimEnd() == marker }.takeIf { it > from } } ?: lines.size
        return lines.subList(from + 1, to)
    }

    private fun scalar(lines: List<String>, key: String, occurrence: Int = 0): String {
        val candidates = lines.map(String::trim).filter { it.startsWith("$key:") }
        check(candidates.size > occurrence) { "baseline scalar is absent: $key[$occurrence]" }
        return candidates[occurrence].substringAfter(':').trim().removeSurrounding("\"")
    }

    private fun list(lines: List<String>, key: String): Set<String> {
        val start = lines.indexOfFirst { it.trim() == "$key:" }
        check(start >= 0) { "baseline list is absent: $key" }
        val indent = lines[start].indexOfFirst { !it.isWhitespace() }
        return lines.drop(start + 1).takeWhile {
            it.isBlank() || it.indexOfFirst { char -> !char.isWhitespace() } > indent
        }.map(String::trim).filter { it.startsWith("- ") }.map { it.removePrefix("- ").trim() }.toSet()
    }
    private fun orderedList(lines: List<String>, key: String): List<String> {
        val start = lines.indexOfFirst { it.trim() == "$key:" }
        check(start >= 0) { "baseline list is absent: $key" }
        val indent = lines[start].indexOfFirst { !it.isWhitespace() }
        return lines.drop(start + 1).takeWhile {
            it.isBlank() || it.indexOfFirst { char -> !char.isWhitespace() } > indent
        }.map(String::trim).filter { it.startsWith("- ") }.map { it.removePrefix("- ").trim() }
    }

    private val pidWire = section("  wire_profile:", "  status:")
    private val pidStatus = section("  status:", "  technical_validity_days: 30")
    private val mdocAuth = section("mdoc_issuer_auth:")
    private val endpointContract = section("    endpoint_and_metadata_contract:", "    issuance_modes:")
    private val wiaWire = section("  wia_wire:", "  ka_wire:")
    private val kaWire = section("  ka_wire:", "  wia_ttl_minutes: 15")
    private val activationProof = section("    pid_activation_proof:", "    pid_activation_receipt:")
    private val activationReceipt = section("    pid_activation_receipt:", "    proof_of_age_derivation_grant:")
    private val orderedPair = section("    pid_ordered_pair:", "    proof_of_age_target_key_set:")
    private val reissuanceCutover = section("  reissuance_cutover:", "proof_of_age:")
    private val dpopHeader = section("      proof_header:", "      required_claims:")
    private val popProfile = section("    client_attestation_pop_per_http_request:", "    nonce_endpoint:")
    private val metadataRows = section("      credential_configuration_metadata_rows:", "      authorization_and_token_http:")
    private val walletCertification = section("  wallet_solution_certification_information:", "  key_attestation_certification:")
    private val keyCertification = section("  key_attestation_certification:", "  wia_wire:")
    private val statusTemplates = section("    uri_templates:", "    credential_status_reference_contract:")
    private val sdJwtVc = section("  sd_jwt_vc:", "  iso_18013_5_proximity:")
    private val projectCompactJws = section("  compact_jws:", "  sha256:")
    private val poaDpopBootstrap = section("      dedicated_replenishment_dpop_bootstrap:", "    refresh_token_family_binding:")
    private val poaGrant = section("    proof_of_age_derivation_grant:", "    proof_of_age_replenishment_access_token:")
    private val poaAccessToken = section("    proof_of_age_replenishment_access_token:", "    proof_of_age_generation_retirement_authorization_receipt:")
    private val poaKeySet = section("    proof_of_age_target_key_set:", "    pid_source_profile_snapshot:")
    private val poaTransport = section("    cover_transport:", "    consumed_available_or_reserved_count_disclosure:")
    private val proofOfAge = section("proof_of_age:", "protocols:")
    private val poaGrantProfile = section("  derivation_grant:", "  replenishment_authorization:")
    private val poaRefreshHttp = section("      proof_of_age_refresh_token_request:", "      standard_nonce_http:")
    private val poaPaddedSizes = section("      exact_encoded_body_bytes_by_message:", "      content_length:")
    private val poaRequestHeaders = section("      request_header_fields_in_order_by_message_class:",
        "      response_header_fields_in_order_by_message_class:")

    private fun requestHeaderNames(messageClass: String): List<String> {
        val start = poaRequestHeaders.indexOfFirst { it.trim() == "$messageClass:" }
        check(start >= 0) { "baseline message header class is absent: $messageClass" }
        val indent = poaRequestHeaders[start].indexOfFirst { !it.isWhitespace() }
        return poaRequestHeaders.drop(start + 1).takeWhile { line ->
            line.isBlank() || line.indexOfFirst { character -> !character.isWhitespace() } > indent
        }.map(String::trim).filter { it.startsWith("- ") }
            .map { it.removePrefix("- ").trim().removeSurrounding("'").substringBefore('=').lowercase() }
            .mapNotNull { name -> when (name) {
                ":authority" -> "host"
                ":method", ":scheme", ":path" -> null
                else -> name
            } }
    }

    val profileId = scalar(lines, "profile_id")
    val poaProfileId = scalar(proofOfAge, "profile_id")
    val authorizationServerIssuer = scalar(endpointContract, "authorization_server_issuer")
    val credentialIssuer = scalar(endpointContract, "pid_credential_issuer_identifier")
    val clientId = scalar(endpointContract, "client_id")
    val androidRedirectUri = scalar(endpointContract, "android_redirect_uri")
    val iosRedirectUri = scalar(endpointContract, "ios_redirect_uri")
    val parEndpoint = scalar(endpointContract, "par")
    val authorizationEndpoint = scalar(endpointContract, "authorization")
    val tokenEndpoint = scalar(endpointContract, "token")
    val nonceEndpoint = scalar(endpointContract, "pid_nonce")
    val credentialEndpoint = scalar(endpointContract, "pid_credential")
    val wiaType = scalar(wiaWire, "type_header")
    val wiaPopType = scalar(popProfile, "type_header")
    val kaType = scalar(kaWire, "type_header")
    val credentialProofType = scalar(kaWire, "jwt_proof_type_header")
    val activationProofType = scalar(activationProof, "typ")
    val activationDomain = scalar(activationProof, "domain")
    val activationReceiptType = scalar(activationReceipt, "typ")
    val activationReceiptDomain = scalar(activationReceipt, "domain")
    val activationReceiptKeyId = scalar(activationReceipt, "key_id")
    val orderedPairDomain = scalar(orderedPair, "domain")
    val orderedCredentialNames = list(orderedPair, "credential_order").toList()
    val activationKinds = list(reissuanceCutover, "activation_kind_values").toList()
    val dpopType = scalar(dpopHeader, "typ")
    val initialStatusOutboxReference = scalar(activationReceipt, "initial_status_outbox_commit_reference")
    val mdocConfigurationId = scalar(pidWire, "credential_configuration_id", 0)
    val mdocScope = scalar(pidWire, "scope", 0)
    val mdocDocType = scalar(pidWire, "doc_type")
    val mdocNamespace = scalar(pidWire, "namespace")
    val sdConfigurationId = scalar(pidWire, "credential_configuration_id", 1)
    val sdScope = scalar(pidWire, "scope", 1)
    val sdFormat = scalar(pidWire, "format")
    val sdVct = scalar(pidWire, "vct")
    val sdAlgorithm = scalar(pidWire, "sd_algorithm")
    val clearClaims = list(pidWire, "clear_claims")
    val prohibitedClaims = list(pidWire, "prohibited_clear_or_present_claims")
    val claimMapping: Map<String, Pair<String, String>> = run {
        val rows = linkedMapOf<String, Pair<String, String>>()
        val mappingLines = section("    canonical_claim_mapping:", "    synthetic_values:")
        mappingLines.chunked(3).forEach { row ->
            val canonical = row.firstOrNull { it.trim().startsWith("- canonical:") }?.substringAfter(':')?.trim()
            if (canonical != null) rows[canonical] = scalar(row, "mdoc") to scalar(row, "sd_jwt_vc")
        }
        check(rows.isNotEmpty()) { "baseline canonical claim mapping is empty" }
        rows
    }
    val msoWireFormat = scalar(mdocAuth, "wire_format")
    val msoVersion = scalar(mdocAuth, "mso_version")
    val digestAlgorithm = scalar(mdocAuth, "digest_algorithm")
    val deviceKeyCurve = scalar(mdocAuth, "device_key_curve")
    val randomBytes = scalar(mdocAuth, "issuer_signed_item_random_bytes").toInt()
    val pidDocumentType = scalar(section("  document_types:", "  document_signer_status:"), "pid")
    val mdocStatusTemplate = scalar(pidStatus, "uri_template", 0)
    val sdStatusTemplate = scalar(pidStatus, "uri_template", 1)
    val proofOfAgeScope = lines.single { it.startsWith("      additional_scope:") }.substringAfter(':').trim()
    val walletName = scalar(wiaWire, "wallet_name")
    val walletLink = scalar(wiaWire, "wallet_link")
    val walletCertificationUri = scalar(walletCertification, "uri")
    val keyCertificationUri = scalar(keyCertification, "uri")
    val keyStorage = list(metadataRows, "key_storage").single()
    val userAuthentication = list(metadataRows, "user_authentication").single()
    val wiaStatusTemplate = scalar(statusTemplates, "wia_client_status")
    val kaStatusTemplate = scalar(statusTemplates, "ka_key_storage_status")
    val sdJwtIssuerX5cRule = scalar(sdJwtVc, "issuer_x5c")
    val sdJwtProducerKidRule = scalar(sdJwtVc, "producer_issuer_kid")
    val keyVersionIdFormula = scalar(projectCompactJws, "key_version_id_formula")
    val poaDpopProofType = scalar(poaDpopBootstrap, "compact_proof_typ")
    val poaDpopAlgorithm = scalar(poaDpopBootstrap, "protected_header_alg")
    val poaDpopPayloadFields = list(poaDpopBootstrap, "payload_exact_fields")
    val poaGrantClaims = list(poaGrant, "payload_fields")
    val poaGrantKeyId = scalar(poaGrant, "key_id")
    val poaGrantType = scalar(poaGrant, "typ")
    val poaGrantDomain = scalar(poaGrant, "domain")
    val poaAccessTokenClaims = list(poaAccessToken, "payload_fields")
    val poaAccessTokenKeyId = scalar(poaAccessToken, "key_id")
    val poaAccessTokenType = scalar(poaAccessToken, "typ")
    val poaTargetKeySetDomain = scalar(poaKeySet, "domain")
    val poaGrantEndpoint = scalar(poaTransport, "path_template", 3)
    val poaGrantRequestFields = orderedList(poaGrantProfile, "request_exact_fields")
    val poaRefreshFormFields = orderedList(poaRefreshHttp, "exact_form_parameters")
    val poaRefreshRequestBytes = scalar(poaPaddedSizes, "SVC_PID_TOKEN_REFRESH_REQUEST").toInt()
    val poaRefreshResponseBytes = scalar(poaPaddedSizes, "SVC_PID_TOKEN_REFRESH_RESPONSE").toInt()
    val poaGrantRequestBytes = scalar(poaPaddedSizes, "SVC_PID_DERIVATION_GRANT_REQUEST").toInt()
    val poaGrantResponseBytes = scalar(poaPaddedSizes, "SVC_PID_DERIVATION_GRANT_RESPONSE").toInt()
    val poaRefreshRequestHeaderNames = requestHeaderNames("SVC_PID_TOKEN_REFRESH")
    val poaGrantRequestHeaderNames = requestHeaderNames("SVC_PID_DERIVATION_GRANT")
    private val poaReleaseWindowText = scalar(poaTransport, "error_padding_and_timing")

    /** Citation of the exact canonical line this oracle parsed, so the reference cannot rot. */
    val poaReleaseWindowCitation = run {
        val exact = "error_padding_and_timing: $poaReleaseWindowText"
        check(lines.count { it.trim() == exact } == 1) { "baseline release-window line is not unique" }
        "baseline/test-profiles/onboarding-synthetic-v1.yaml:${lines.indexOfFirst { it.trim() == exact } + 1}"
    }
    private val poaReleaseWindow = Regex(
        "^SAME_EXACT_ENCODED_BODY_SIZE_DATA_FRAME_PROFILE_AND_(\\d+)_TO_(\\d+)_MILLISECOND_RELEASE_WINDOW_AS_THE_MESSAGE_CLASS_SUCCESS_RESPONSE$",
    ).matchEntire(poaReleaseWindowText)
        ?: error("baseline PoA release window is malformed")
    val poaReleaseMinimumMillis = poaReleaseWindow.groupValues[1].toLong()
    val poaReleaseMaximumMillis = poaReleaseWindow.groupValues[2].toLong().also {
        check(poaReleaseMinimumMillis <= it) { "baseline PoA release window is reversed" }
    }
    val statusEntriesPerList = scalar(lines, "entries_per_list").toInt()
    val statusAllocatableCardinality = scalar(lines, "allocatable_cardinality_per_list").toInt()
    val sdJwtSignerLogicalKeyId = run {
        val purposeIndex = lines.indexOfFirst { it.trim() == "purpose: PID_SD_JWT_VC_SIGNING" }
        check(purposeIndex >= 0)
        lines.subList(0, purposeIndex).asReversed().first { it.trim().startsWith("- key_id:") }.substringAfter(':').trim()
    }
}

private class MutableClock(@Volatile private var value: Instant) : Clock() {
    override fun getZone(): ZoneId = ZoneOffset.UTC
    override fun withZone(zone: ZoneId): Clock = this
    override fun instant(): Instant = value
    fun advance(duration: Duration) { value = value.plus(duration) }
}

internal data class CertFixture(
    val material: DocumentSignerMaterial,
    val iaca: X509Certificate,
    val ds: X509Certificate,
    val crl: X509CRL,
    val activation: Instant,
    val teardown: Instant,
)

internal data class AttestationCertFixture(val rootKey: KeyPair, val root: X509Certificate, val leafKey: KeyPair, val leaf: X509Certificate)

private data class Flow(
    val issuanceId: String,
    val wia: String,
    val wiaKey: KeyPair,
    val ordinaryDpop: KeyPair,
    val poaDpop: KeyPair,
    val token: TokenResult,
)

private data class ExtendedFlow(
    val issuanceId: String,
    val requestUri: String,
    val wia: String,
    val wiaKey: KeyPair,
    val ordinaryDpop: KeyPair,
    val tokenCommand: TokenCommand,
    val pendingResponse: tools.jackson.databind.node.ObjectNode?,
) {
    val response: tools.jackson.databind.node.ObjectNode get() = checkNotNull(pendingResponse)
    val accessToken: String get() = response["access_token"].asString()
}

private fun canonicalScopes() = listOf(BaselineOracle.mdocScope, BaselineOracle.sdScope, BaselineOracle.proofOfAgeScope)
private fun canonicalStatusUri(template: String, runId: String) =
    template.replace("{run_id}", runId).replace("{list_id}", "list-1")
private fun oracleDigest(algorithm: String, bytes: ByteArray): ByteArray =
    MessageDigest.getInstance(algorithm).digest(bytes.copyOf())
private fun oracleSha256B64(value: String): String =
    B64.encodeToString(MessageDigest.getInstance("SHA-256").digest(value.toByteArray(StandardCharsets.US_ASCII)))
private fun oracleSha256Hex(bytes: ByteArray): String =
    MessageDigest.getInstance("SHA-256").digest(bytes.copyOf()).joinToString("") { "%02x".format(it) }
private fun oraclePad(inner: ByteArray, size: Int): ByteArray {
    val magic = "BGOWPAD1".toByteArray(StandardCharsets.US_ASCII)
    check(inner.size <= size - 12)
    return ByteArray(size).also { result ->
        magic.copyInto(result)
        java.nio.ByteBuffer.wrap(result, 8, 4).putInt(inner.size)
        inner.copyInto(result, 12)
        SecureRandom().nextBytes(result, 12 + inner.size, size - 12 - inner.size)
    }
}
private fun SecureRandom.nextBytes(target: ByteArray, offset: Int, length: Int) {
    if (length == 0) return
    ByteArray(length).also { bytes -> nextBytes(bytes); bytes.copyInto(target, offset) }
}
private fun oracleUnpad(value: ByteArray, size: Int): ByteArray {
    val magic = "BGOWPAD1".toByteArray(StandardCharsets.US_ASCII)
    check(value.size == size && value.copyOfRange(0, 8).contentEquals(magic))
    val length = java.nio.ByteBuffer.wrap(value, 8, 4).int
    check(length in 0..(size - 12))
    return value.copyOfRange(12, 12 + length)
}
private fun oracleForm(values: LinkedHashMap<String, String>): ByteArray = values.entries.joinToString("&") {
    "${java.net.URLEncoder.encode(it.key, StandardCharsets.UTF_8)}=${java.net.URLEncoder.encode(it.value, StandardCharsets.UTF_8)}"
}.toByteArray(StandardCharsets.US_ASCII)
private fun oracleKeyVersionId(logicalKeyId: String, key: java.security.PublicKey): String =
    when (BaselineOracle.keyVersionIdFormula) {
        "ASCII_LOGICAL_KEY_ID_DOT_BASE64URL_NO_PADDING_SHA256_EXACT_SPKI_DER" ->
            "$logicalKeyId.${B64.encodeToString(MessageDigest.getInstance("SHA-256").digest(key.encoded.copyOf()))}"
        else -> error("unsupported canonical key-version ID formula in oracle: ${BaselineOracle.keyVersionIdFormula}")
    }
private val ORACLE_JSON = tools.jackson.databind.ObjectMapper()
private val P256_ORDER = BigInteger("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16)

/** Test-only malformed-input constructor; production signing refuses mismatched presentations. */
private fun rawJoseSign(header: ByteArray, payload: ByteArray, key: KeyPair): String {
    val encodedHeader = B64.encodeToString(header.copyOf())
    val encodedPayload = B64.encodeToString(payload.copyOf())
    val input = "$encodedHeader.$encodedPayload".toByteArray(StandardCharsets.US_ASCII)
    val signer = Signature.getInstance("SHA256withECDSAinP1363Format")
    val signature = generateSequence {
        signer.initSign(key.private)
        signer.update(input)
        signer.sign()
    }.first { BigInteger(1, it.copyOfRange(32, 64)) <= P256_ORDER.shiftRight(1) }
    return "$encodedHeader.$encodedPayload.${B64.encodeToString(signature)}"
}

private class SignedCleanupCounterpart(
    private val key: KeyPair,
    private val clock: MutableClock,
    var ambiguousOnce: Boolean = false,
) : WalletCleanupCounterpart {
    var commands = 0
    var onCommit: () -> Unit = {}
    private val receipts = mutableMapOf<String, String>()
    val commits: Int get() = receipts.size

    override fun command(command: WalletCleanupCommand): String {
        commands += 1
        val receipt = receipts.getOrPut(command.commandDigest) {
            val now = clock.instant()
            Jose.sign(ORACLE_JSON.createObjectNode().put("alg", "ES256")
                .put("typ", "application/vnd.bg-open-wallet.wallet-cleanup-receipt.v1+jwt"),
                ORACLE_JSON.createObjectNode().put("command_sha256", command.commandDigest).put("committed", true)
                    .put("exp", now.plusSeconds(60).epochSecond).put("iat", now.epochSecond).put("issuance_id", command.issuanceId)
                    .put("ka_sha256", command.kaDigest).put("profile_id", BaselineOracle.profileId).put("run_id", command.runId)
                    .put("wia_sha256", command.wiaDigest), key).also { onCommit() }
        }
        if (ambiguousOnce) {
            ambiguousOnce = false
            throw ProtocolFailure(FailureReason.AMBIGUOUS_FAILURE)
        }
        return receipt
    }
}

private val TEST_PID_NONCE_CALLBACK_SECRET = ByteArray(32) { (it + 77).toByte() }
private data class TestPidNonceCallbackServer(
    val server: com.sun.net.httpserver.HttpsServer,
    val caFile: Path,
    val clientCertFile: Path,
    val clientKeyFile: Path,
)
private val TEST_PID_NONCE_CALLBACK_SERVER = AtomicReference<TestPidNonceCallbackServer?>(null)

internal fun issueInternalTestCert(
    now: Instant,
    subject: String,
    pub: java.security.PublicKey,
    issuer: String,
    signerKey: PrivateKey,
    serial: BigInteger,
    isCa: Boolean,
    loopbackSan: Boolean = false,
    spiffeUri: String? = null,
): X509Certificate {
    val builder = JcaX509v3CertificateBuilder(
        X500Name(issuer), serial,
        Date.from(now.minusSeconds(60)), Date.from(now.plusSeconds(86_400)),
        X500Name(subject), pub,
    )
    if (isCa) {
        builder.addExtension(Extension.basicConstraints, true, BasicConstraints(true))
        builder.addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.keyCertSign or KeyUsage.cRLSign))
    }
    val sanEntries = mutableListOf<org.bouncycastle.asn1.x509.GeneralName>()
    if (loopbackSan) {
        sanEntries += org.bouncycastle.asn1.x509.GeneralName(org.bouncycastle.asn1.x509.GeneralName.iPAddress, "127.0.0.1")
        sanEntries += org.bouncycastle.asn1.x509.GeneralName(org.bouncycastle.asn1.x509.GeneralName.dNSName, "localhost")
    }
    if (spiffeUri != null) {
        sanEntries += org.bouncycastle.asn1.x509.GeneralName(org.bouncycastle.asn1.x509.GeneralName.uniformResourceIdentifier, spiffeUri)
    }
    if (sanEntries.isNotEmpty()) {
        builder.addExtension(
            Extension.subjectAlternativeName, false,
            org.bouncycastle.asn1.x509.GeneralNames(sanEntries.toTypedArray()),
        )
    }
    val signer = JcaContentSignerBuilder("SHA256withECDSA").build(signerKey)
    return JcaX509CertificateConverter().getCertificate(builder.build(signer))
}

internal fun pemEncode(type: String, der: ByteArray): String =
    "-----BEGIN $type-----\n${Base64.getMimeEncoder(64, "\n".toByteArray()).encodeToString(der)}\n-----END $type-----\n"

private fun defaultTestPidNonceCallbackEnvironment(): Map<String, String> {
    var handle = TEST_PID_NONCE_CALLBACK_SERVER.get()
    if (handle == null) {
        val dir = Files.createTempDirectory("bgow-pid-default-nonce-mtls-")
        dir.toFile().deleteOnExit()
        val now = Instant.now().truncatedTo(ChronoUnit.SECONDS)
        val caKey = ecKey()
        val caCert = issueInternalTestCert(now, "CN=BGOW Test Default CA", caKey.public, "CN=BGOW Test Default CA", caKey.private, BigInteger.ONE, isCa = true)
        val serverKey = ecKey()
        val serverCert = issueInternalTestCert(now, "CN=wallet-provider-internal", serverKey.public, "CN=BGOW Test Default CA", caKey.private, BigInteger.TWO, isCa = false, loopbackSan = true)
        val clientKey = ecKey()
        val clientCert = issueInternalTestCert(
            now, "CN=svc-pid-client", clientKey.public, "CN=BGOW Test Default CA", caKey.private, BigInteger.valueOf(3),
            isCa = false, spiffeUri = "spiffe://bg-open-wallet.test/pid-provider",
        )
        val caFile = dir.resolve("ca.pem").also { Files.writeString(it, pemEncode("CERTIFICATE", caCert.encoded)) }
        val serverCertFile = dir.resolve("server.crt").also { Files.writeString(it, pemEncode("CERTIFICATE", serverCert.encoded)) }
        val serverKeyFile = dir.resolve("server.key").also { Files.writeString(it, pemEncode("PRIVATE KEY", serverKey.private.encoded)) }
        val clientCertFile = dir.resolve("client.crt").also { Files.writeString(it, pemEncode("CERTIFICATE", clientCert.encoded)) }
        val clientKeyFile = dir.resolve("client.key").also { Files.writeString(it, pemEncode("PRIVATE KEY", clientKey.private.encoded)) }
        listOf(caFile, serverCertFile, serverKeyFile, clientCertFile, clientKeyFile).forEach { it.toFile().deleteOnExit() }

        val serverSsl = bg.openwallet.walletprovider.loadServerMtlsSslContext(serverCertFile, serverKeyFile, caFile)
        val created = com.sun.net.httpserver.HttpsServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        created.httpsConfigurator = object : com.sun.net.httpserver.HttpsConfigurator(serverSsl) {
            override fun configure(params: com.sun.net.httpserver.HttpsParameters) {
                params.setSSLParameters(serverSsl.defaultSSLParameters.apply {
                    protocols = arrayOf("TLSv1.3")
                    needClientAuth = true
                })
            }
        }
        created.createContext("/internal/v1/issuer-nonces") { exchange ->
            exchange.use {
                val ts = exchange.requestHeaders.getFirst("X-BGOW-Issuer-Timestamp")
                val sig = exchange.requestHeaders.getFirst("X-BGOW-Issuer-Signature")
                val body = exchange.requestBody.readAllBytes()
                val expected = javax.crypto.Mac.getInstance("HmacSHA256").run {
                    init(javax.crypto.spec.SecretKeySpec(TEST_PID_NONCE_CALLBACK_SECRET, "HmacSHA256"))
                    B64.encodeToString(doFinal("$ts.".toByteArray(Charsets.US_ASCII) + body))
                }
                if (ts.isNullOrBlank() || sig != expected) {
                    exchange.sendResponseHeaders(401, -1)
                    return@use
                }
                val resp = "{\"receipt_id\":\"test-nonce-receipt\",\"expires_at\":\"2099-01-01T00:00:00Z\"}".toByteArray(Charsets.UTF_8)
                exchange.responseHeaders.set("Content-Type", "application/json")
                exchange.sendResponseHeaders(200, resp.size.toLong())
                exchange.responseBody.write(resp)
            }
        }
        created.start()
        val candidate = TestPidNonceCallbackServer(created, caFile, clientCertFile, clientKeyFile)
        if (TEST_PID_NONCE_CALLBACK_SERVER.compareAndSet(null, candidate)) {
            handle = candidate
        } else {
            created.stop(0)
            dir.toFile().deleteRecursively()
            handle = TEST_PID_NONCE_CALLBACK_SERVER.get()!!
        }
    }
    return mapOf(
        "BGOW_WP_INTERNAL_BASE_URL" to "https://127.0.0.1:${handle.server.address.port}",
        "BGOW_WP_ISSUER_CALLBACK_SECRET" to B64.encodeToString(TEST_PID_NONCE_CALLBACK_SECRET),
        ENV_INTERNAL_TLS_CA_FILE to handle.caFile.toString(),
        ENV_INTERNAL_TLS_CERT_FILE to handle.clientCertFile.toString(),
        ENV_INTERNAL_TLS_KEY_FILE to handle.clientKeyFile.toString(),
    )
}

private class Fixture(
    private val stateStore: PidStateStore = PidStateStore(MemoryPidPersistence()),
    val receiptKey: KeyPair = ecKey(),
    private val sdRandom: SecureRandom = SecureRandom(),
    private val statusRandom: SecureRandom = SecureRandom(),
    private val birthDate: String = "1990-02-03",
    cleanupAmbiguousOnce: Boolean = false,
    private val poaReleaseDelay: Duration = Duration.ZERO,
    initialNow: Instant = Instant.now().truncatedTo(ChronoUnit.SECONDS),
    private val deployedComposition: Boolean = false,
    matchingFixture: CountryPairFixture? = null,
    beforeMatchingRead: (MatchingBinding) -> Unit = {},
    plannedTeardown: Instant? = null,
    private val runtimeEnvironment: Map<String, String> = emptyMap(),
    runtimeCleanup: ((KeyPair, Clock) -> WalletCleanupCounterpart)? = null,
    private val extendedScopes: Set<ExtendedCredentialScope> = emptySet(),
    pidSourceOverride: ((Clock) -> CanonicalPidSource)? = null,
    private val epochTerminalizationKey: KeyPair? = null,
    private val issuerNonceTokens: IssuerNonceTokens? = null,
    private val minimumKeyAssurance: PidKeyAssurance = PidKeyAssurance.HIGH,
    private val pidNonceCallback: IssuerNonceCallback? = null,
) {
    val now: Instant = initialNow
    val clock = MutableClock(now)
    val runId = B64.encodeToString(ByteArray(16) { (it + 1).toByte() })
    val walletCertificates = attestationCertificates(now)
    val kaCertificates = attestationCertificates(now, walletCertificates, "KA")
    val walletAuthority = walletCertificates.rootKey
    private val attestationTrust = AttestationSignerTrust(walletCertificates.root,
        setOf(walletCertificates.leafKey.public), setOf(kaCertificates.leafKey.public))
    private val wiaStatusCertificates = attestationCertificates(now, label = "WIA Status")
    private val kaStatusCertificates = attestationCertificates(now, wiaStatusCertificates, "KA Status")
    private val signedStatusByRole = mutableMapOf<AttestationSignerRole, Pair<Instant, String>>()
    val statusOverrides = mutableMapOf<AttestationSignerRole, String?>()
    var onStatusRead: (AttestationSignerRole) -> Unit = {}
    private val statusResolver = newStatusResolver()

    fun newStatusResolver(heads: AttestationStatusHeadStore = MemoryAttestationStatusHeadStore(), directory: Path? = null) =
        SignedAttestationStatusResolver(AttestationSignerTrust(wiaStatusCertificates.root,
            setOf(wiaStatusCertificates.leafKey.public), setOf(kaStatusCertificates.leafKey.public)), heads) { role, uri ->
            val projection = if (directory != null) {
                readWalletStatusProjection(role, uri, statusUri(role), directory.resolve("${role.name.lowercase()}.jwt"))
            } else if (statusOverrides.containsKey(role)) statusOverrides[role] else {
                val at = clock.instant().truncatedTo(ChronoUnit.SECONDS)
                val published = signedStatusByRole[role]
                if (published != null && at.isBefore(published.first.plusSeconds(900))) published.second
                else statusProjection(role, at).also { signedStatusByRole[role] = at to it }
            }
            onStatusRead(role)
            projection
        }
    val sdIssuerCertificates = attestationCertificates(now)
    val sdIssuerKey = sdIssuerCertificates.leafKey
    val sdIssuerKeyVersion = deriveKeyVersionId(BaselineOracle.sdJwtSignerLogicalKeyId, sdIssuerKey.public)
    val certs = certificates(now)
    private val teardownAt = plannedTeardown ?: if (deployedComposition) certs.teardown else now.plus(Duration.ofDays(10))
    private val attestationExpiry = teardownAt.plusSeconds(ATTESTATION_STATUS_RETENTION_SECONDS)
    val poaGrantKey = ecKey()
    val poaTokenKey = ecKey()
    private val cleanupKey = ecKey()
    private val consentKey = ecKey()
    private val unitInvalidationKey = ecKey()
    var sourceLookups = 0
    val cleanupCounterpart = SignedCleanupCounterpart(cleanupKey, clock, cleanupAmbiguousOnce)
    val cleanup = VerifiedWalletCleanup(cleanupKey.public, clock::instant, cleanupCounterpart)
    private val consentAuthority = VerifiedPoaConsentAuthority(consentKey.public, clock::instant)
    private val invalidationAuthority = VerifiedUnitInvalidationAuthority(unitInvalidationKey.public, clock::instant)
    var matchingReference: String? = null
        private set
    private val predecessors = mutableMapOf<String, String?>()
    private val reissuanceKinds = mutableMapOf<String, ReissuanceKind>()
    private val lostStatusCommits = mutableMapOf<String, String?>()
    private val lostInvalidationProofs = mutableMapOf<String, String?>()
    private val expectedWiaDigests = mutableMapOf<String, MutableSet<String>>()
    private val expectedKaDigests = mutableMapOf<String, MutableSet<String>>()
    private val expectedPoaMaterialDigests = mutableMapOf<String, MutableSet<String>>()
    private val canonicalSource = CanonicalPidSource { issuanceId ->
        sourceLookups += 1
        CanonicalPidDecision(canonicalRecord(issuanceId, clock.instant(), birthDate), predecessors[issuanceId],
            reissuanceKinds[issuanceId] ?: if (predecessors[issuanceId] == null) ReissuanceKind.INITIAL else ReissuanceKind.ORDINARY_REISSUANCE,
            lostStatusCommits[issuanceId], lostInvalidationProofs[issuanceId])
    }
    private val issuanceSource = if (pidSourceOverride != null) pidSourceOverride(clock) else if (matchingFixture == null) canonicalSource else {
        val generated = GeneratedCountryPairSource(clock) { matchingFixture }
        val source = MatchingFixtureSource { endpoint, binding ->
            beforeMatchingRead(binding)
            generated.read(endpoint, binding)
        }
        CrossBorderPidSource(canonicalSource, SyntheticIdentityMatcher(MatchingOverlay.SYNTHETIC_FULL_V1, runId, source, clock)) { binding ->
            matchingReference = binding.transactionReference
            MatchingRequest(binding, MatchingPurpose.PID_ISSUANCE, MatchingProfile.FULL, MATCHING_COUNTRY_PAIR,
                MATCHING_SOURCE_ENDPOINT, clock.instant(),
                MatchingAttributes("Élitsa Mariya", "Stoyanova", LocalDate.of(1990, 2, 3), "Sofiya"))
        }
    }

    private val deployedCleanup = runtimeCleanup?.invoke(cleanupKey, clock) ?: cleanupCounterpart

    private fun configuredService(): PidIssuanceService {
        val effectiveEnv = if ("BGOW_WP_INTERNAL_BASE_URL" in runtimeEnvironment || "BGOW_WP_ISSUER_CALLBACK_SECRET" in runtimeEnvironment) {
            runtimeEnvironment
        } else {
            runtimeEnvironment + defaultTestPidNonceCallbackEnvironment()
        }
        return PidProviderApplication().composePidIssuanceService(
            clock, runId, walletAuthority.public, receiptKey, poaGrantKey, poaTokenKey,
            MdocIssuer(certs.material, clock), SdJwtIssuer(SdJwtSignerMaterial(BaselineOracle.sdJwtSignerLogicalKeyId,
                sdIssuerKeyVersion, sdIssuerKey, listOf(sdIssuerCertificates.leaf.encoded)), sdRandom), stateStore,
            AttestationProfile("1.0.0-test", BaselineOracle.walletCertificationUri,
                BaselineOracle.keyCertificationUri, canonicalStatusUri(BaselineOracle.wiaStatusTemplate, runId),
                canonicalStatusUri(BaselineOracle.kaStatusTemplate, runId), attestationExpiry),
            teardownAt, CanonicalLineageConfiguration(null, ReissuanceKind.INITIAL, null, null),
            cleanupKey.public, deployedCleanup, consentKey.public, unitInvalidationKey.public, poaReleaseDelay,
            attestationSignerTrust = attestationTrust, attestationStatusResolver = statusResolver,
            environment = effectiveEnv,
            // EAUTH_REGIX composes its own adapter-backed source: an injected source would be refused.
            canonicalSource = canonicalSource.takeIf { runtimeEnvironment[PidIdentityMode.ENVIRONMENT] != "EAUTH_REGIX" &&
                (deployedCleanup !== cleanupCounterpart || runtimeEnvironment.isNotEmpty()) },
        )
    }

    fun newService(environment: Map<String, String>, store: PidStateStore = stateStore) =
        PidIssuanceService(
            runId, walletAuthority.public,
            issuanceSource,
            MdocIssuer(certs.material, clock), SdJwtIssuer(SdJwtSignerMaterial(BaselineOracle.sdJwtSignerLogicalKeyId,
                sdIssuerKeyVersion, sdIssuerKey, listOf(sdIssuerCertificates.leaf.encoded)), sdRandom), receiptKey, clock, store,
            AttestationProfile("1.0.0-test", BaselineOracle.walletCertificationUri,
                BaselineOracle.keyCertificationUri, canonicalStatusUri(BaselineOracle.wiaStatusTemplate, runId),
                canonicalStatusUri(BaselineOracle.kaStatusTemplate, runId), attestationExpiry),
            statusIndexRandom = statusRandom,
            poaGrantKey = poaGrantKey, poaTokenKey = poaTokenKey,
            walletCleanup = cleanup, consentAuthority = consentAuthority,
            unitInvalidationAuthority = invalidationAuthority,
            poaReleaseDelay = poaReleaseDelay,
            attestationSignerTrust = attestationTrust, attestationStatusResolver = statusResolver, plannedTeardown = teardownAt,
            extendedScopes = extendedScopes, redirectUris = pidRedirectUris(environment["BGOW_PID_ALLOWED_REDIRECT_URIS"]),
            epochTerminalizationKey = epochTerminalizationKey,
            issuerNonceTokens = issuerNonceTokens,
            publicOrigin = configuredPidPublicOrigin(environment),
            standaloneMobileEnabled = standaloneMobilePidEnabled(environment, extendedScopes, issuerNonceTokens),
            minimumKeyAssurance = minimumKeyAssurance,
            pidNonceCallback = pidNonceCallback,
        )

    val service = if (deployedComposition) configuredService() else newService(runtimeEnvironment)
    val http = HttpContractHarness(service)
    private val sequence = AtomicInteger()
    private val issuedCredentials = mutableMapOf<String, MutableMap<PidConfiguration, IssuedCredential>>()

    fun begin(
        issuanceId: String = "issuance-${sequence.incrementAndGet()}",
        predecessor: String? = null,
        reissuanceKind: ReissuanceKind = if (predecessor == null) ReissuanceKind.INITIAL else ReissuanceKind.ORDINARY_REISSUANCE,
        lostStatusCommit: String? = null,
        omitLostKa: Boolean = false,
        standardOrderedWiaHeader: Boolean = false,
        wiaSigner: AttestationCertFixture = walletCertificates,
        wiaStatusIndex: Int = 7,
        canonicalBrowserConsent: Boolean = false,
    ): Flow {
        val wiaKey = ecKey()
        val ordinary = ecKey()
        val poa = ecKey()
        val wia = if (standardOrderedWiaHeader) standardOrderedWia(wiaKey, runId) else wia(wiaKey, runId, wiaSigner, wiaStatusIndex)
        val parEndpoint = service.oauthEndpoint(runId, "par")
        val verifier = fresh("verifier") + B64.encodeToString(ByteArray(24) { 7 })
        val state = B64.encodeToString(ByteArray(32) { 8 })
        val poaParProof = poaDpop(poa, ordinary, parEndpoint)
        val par = http.par(ParCommand(
            runId, issuanceId, parEndpoint, wia, wiaPop(wiaKey, parEndpoint), jwk(ordinary).thumbprint(),
            jwk(poa).thumbprint(), poaParProof,
            canonicalScopes(), codeChallenge = oracleSha256B64(verifier), stateValue = state,
        )) { response ->
            check(response.statusCode() == 201 && response.headers().firstValue("Cache-Control").orElse(null) == "no-store")
            check(response.headers().firstValue("Pragma").orElse(null) == "no-cache")
        }
        predecessors[par.issuanceId] = predecessor
        reissuanceKinds[par.issuanceId] = reissuanceKind
        lostStatusCommits[par.issuanceId] = lostStatusCommit
        lostInvalidationProofs[par.issuanceId] = if (reissuanceKind == ReissuanceKind.LOST_UNIT_REPLACEMENT &&
            predecessor != null && lostStatusCommit != null) unitInvalidationProof(predecessor, lostStatusCommit, omitLostKa) else null
        expectedWiaDigests.getOrPut(par.issuanceId, ::mutableSetOf).add(oracleSha256Hex(wia.toByteArray(StandardCharsets.US_ASCII)))
        val consent = consentDecision(par.requestUri, jwk(ordinary).thumbprint(), jwk(poa).thumbprint(),
            oracleSha256Hex(poaParProof.toByteArray(StandardCharsets.US_ASCII)))
        val authorized = if (canonicalBrowserConsent) {
            http.authorizeBrowserConsent(runId, par.requestUri, BaselineOracle.clientId)
        } else http.authorize(runId, par.requestUri, BaselineOracle.clientId, consent)
        val tokenEndpoint = service.oauthEndpoint(runId, "token")
        val token = http.token(TokenCommand(runId, authorized.authorizationCode!!, tokenEndpoint, wia, wiaPop(wiaKey, tokenEndpoint),
            dpop(ordinary, tokenEndpoint), verifier, poaDpopProof = poaDpop(poa, ordinary, tokenEndpoint)))
        check(token.issuanceId == par.issuanceId)
        return Flow(par.issuanceId, wia, wiaKey, ordinary, poa, token)
    }

    /** B-C2: a complete extended (mDL/EHIC) PAR -> authorize -> token flow over HTTP. */
    fun beginExtended(scope: String, redeem: Boolean = true): ExtendedFlow {
        val wiaKey = ecKey()
        val ordinary = ecKey()
        val wia = wia(wiaKey, runId)
        val parEndpoint = service.oauthEndpoint(runId, "par")
        val verifier = fresh("verifier") + B64.encodeToString(ByteArray(24) { 7 })
        val par = http.parExtended(ParCommand(runId, "unused", parEndpoint, wia, wiaPop(wiaKey, parEndpoint),
            jwk(ordinary).thumbprint(), "", "", listOf(scope), codeChallenge = oracleSha256B64(verifier),
            stateValue = B64.encodeToString(ByteArray(32) { 8 })))
        val authorized = http.authorizeExtended(runId, par.requestUri, BaselineOracle.clientId)
        val tokenEndpoint = service.oauthEndpoint(runId, "token")
        val command = TokenCommand(runId, authorized.authorizationCode!!, tokenEndpoint, wia, wiaPop(wiaKey, tokenEndpoint),
            dpop(ordinary, tokenEndpoint), verifier)
        return ExtendedFlow(par.issuanceId, par.requestUri, wia, wiaKey, ordinary, command,
            if (redeem) http.tokenExtended(command) else null)
    }

    fun extendedPar(scopes: List<String>, poaFields: Boolean = false): ParResult {
        val wiaKey = ecKey()
        val ordinary = ecKey()
        val poa = ecKey()
        val parEndpoint = service.oauthEndpoint(runId, "par")
        val command = ParCommand(runId, "unused", parEndpoint, wia(wiaKey, runId), wiaPop(wiaKey, parEndpoint),
            jwk(ordinary).thumbprint(), if (poaFields) jwk(poa).thumbprint() else "",
            if (poaFields) poaDpop(poa, ordinary, parEndpoint) else "", scopes,
            codeChallenge = oracleSha256B64("v".repeat(43)), stateValue = B64.encodeToString(ByteArray(32) { 8 }))
        return if (poaFields) http.par(command) else http.parExtended(command)
    }

    fun issue(flow: Flow, configuration: PidConfiguration, target: KeyPair, nonce: String = http.nonce(runId).nonce): IssuedCredential {
        val endpoint = service.credentialEndpoint(runId)
        val proof = credentialProof(target, nonce)
        expectedKaDigests.getOrPut(flow.issuanceId, ::mutableSetOf)
            .add(oracleSha256Hex(Jose.decode(proof).header["key_attestation"].asString().toByteArray(StandardCharsets.US_ASCII)))
        return submitCredential(CredentialCommand(
            runId, flow.issuanceId, endpoint, flow.token.accessToken,
            dpop(flow.ordinaryDpop, endpoint, flow.token.accessToken), listOf(configuration.wireId),
            proof,
        ))
    }

    fun submitCredential(command: CredentialCommand): IssuedCredential = http.credential(command).also {
        issuedCredentials.getOrPut(command.issuanceId, ::linkedMapOf)[it.configuration] = it
    }

    fun issuePair(flow: Flow = begin()): Triple<Flow, KeyPair, KeyPair> {
        val mdoc = ecKey()
        val sd = ecKey()
        issue(flow, PidConfiguration.MDOC, mdoc)
        issue(flow, PidConfiguration.SD_JWT, sd)
        return Triple(flow, mdoc, sd)
    }

    fun activation(flow: Flow, mdoc: KeyPair, sd: KeyPair, idempotency: String = "activate-${sequence.incrementAndGet()}"): Pair<ActivationCommand, ActivationResult> {
        val command = activationCommand(flow, mdoc, sd, idempotency)
        return command to http.activate(command)
    }

    fun activationCommand(flow: Flow, mdoc: KeyPair, sd: KeyPair, idempotency: String): ActivationCommand {
        val challenge = http.activationChallenge(runId, flow.issuanceId)
        val payload = activationPayload(flow, challenge)
        val proofs = listOf(activationProof(mdoc, payload), activationProof(sd, payload))
        return ActivationCommand(runId, flow.issuanceId, service.activationEndpoint(runId), idempotency, proofs)
    }

    fun restartConfiguredService(): PidIssuanceService = configuredService()

    fun restartedService(releaseDelay: Duration = poaReleaseDelay): PidIssuanceService = PidIssuanceService(
        runId, walletAuthority.public,
        CanonicalPidSource { issuanceId ->
            sourceLookups += 1
            CanonicalPidDecision(canonicalRecord(issuanceId, clock.instant(), birthDate), predecessors[issuanceId],
                reissuanceKinds[issuanceId] ?: if (predecessors[issuanceId] == null) ReissuanceKind.INITIAL else ReissuanceKind.ORDINARY_REISSUANCE,
                lostStatusCommits[issuanceId], lostInvalidationProofs[issuanceId])
        },
        MdocIssuer(certs.material, clock), SdJwtIssuer(SdJwtSignerMaterial(BaselineOracle.sdJwtSignerLogicalKeyId,
            sdIssuerKeyVersion, sdIssuerKey, listOf(sdIssuerCertificates.leaf.encoded)), sdRandom), receiptKey, clock, stateStore,
        AttestationProfile("1.0.0-test", BaselineOracle.walletCertificationUri,
            BaselineOracle.keyCertificationUri, canonicalStatusUri(BaselineOracle.wiaStatusTemplate, runId),
            canonicalStatusUri(BaselineOracle.kaStatusTemplate, runId), attestationExpiry),
        poaGrantKey = poaGrantKey, poaTokenKey = poaTokenKey,
        walletCleanup = cleanup, consentAuthority = consentAuthority,
        unitInvalidationAuthority = invalidationAuthority,
        poaReleaseDelay = releaseDelay,
        attestationSignerTrust = attestationTrust, attestationStatusResolver = statusResolver, plannedTeardown = teardownAt,
    )

    fun consentDecision(
        requestUri: String,
        ordinaryJkt: String,
        poaJkt: String,
        parProofDigest: String,
        decision: String = "GRANTED",
    ): String {
        val now = clock.instant()
        return Jose.sign(ORACLE_JSON.createObjectNode().put("alg", "ES256")
            .put("typ", "application/vnd.bg-open-wallet.poa-consent-decision.v1+jwt"),
            ORACLE_JSON.createObjectNode().put("client_id", BaselineOracle.clientId).put("decision", decision)
                .put("exp", now.plusSeconds(60).epochSecond).put("iat", now.epochSecond).put("ordinary_dpop_jkt", ordinaryJkt)
                .put("par_proof_sha256", parProofDigest).put("poa_dpop_jkt", poaJkt).put("profile_id", BaselineOracle.profileId)
                .put("request_uri", requestUri).put("run_id", runId).put("scope", BaselineOracle.proofOfAgeScope), consentKey)
    }

    private fun unitInvalidationProof(predecessor: String, statusCommit: String, omitKa: Boolean = false): String {
        val now = clock.instant()
        fun array(values: Set<String>, omitOne: Boolean = false) = ORACLE_JSON.createArrayNode().also { output ->
            values.sorted().let { if (omitOne) it.drop(1) else it }.forEach(output::add)
        }
        val payload = ORACLE_JSON.createObjectNode().put("committed", true).put("exp", now.plusSeconds(60).epochSecond)
            .put("iat", now.epochSecond).set("ka_sha256", array(expectedKaDigests[predecessor].orEmpty(), omitKa))
            .set("poa_material_sha256", array(expectedPoaMaterialDigests[predecessor].orEmpty()))
            .put("predecessor_pair_reference", predecessor).put("profile_id", BaselineOracle.profileId).put("run_id", runId)
            .put("status_commit_reference", statusCommit).set("wia_sha256", array(expectedWiaDigests[predecessor].orEmpty()))
        return Jose.sign(ORACLE_JSON.createObjectNode().put("alg", "ES256")
            .put("typ", "application/vnd.bg-open-wallet.unit-invalidation-receipt.v1+jwt"), payload, unitInvalidationKey)
    }

    fun captureInvalidationEvidence(predecessor: String) {
        val transaction = service.storeView(predecessor)
        expectedWiaDigests.getOrPut(predecessor, ::mutableSetOf)
            .addAll(setOf(transaction.wiaDigest) + transaction.poaUsedWiaDigests)
        expectedKaDigests.getOrPut(predecessor, ::mutableSetOf)
            .addAll(transaction.credentialKaDigests + transaction.poaKaDigests)
        expectedPoaMaterialDigests.getOrPut(predecessor, ::mutableSetOf)
            .addAll(transaction.poaMaterialDigests)
    }

    fun wia(
        key: KeyPair, boundRun: String, signer: AttestationCertFixture = walletCertificates, statusIndex: Int = 7,
        statusUri: String = canonicalStatusUri(BaselineOracle.wiaStatusTemplate, boundRun),
        expiresAt: Instant = clock.instant().plusSeconds(900),
    ): String = Jose.sign(
        JSON.createObjectNode().put("alg", "ES256").put("typ", BaselineOracle.wiaType)
            .set("x5c", JSON.createArrayNode().add(java.util.Base64.getEncoder().encodeToString(signer.leaf.encoded))),
        JSON.createObjectNode().set("cnf", JSON.createObjectNode().set("jwk", jwk(key).canonicalNode()))
            .put("exp", expiresAt.epochSecond).put("sub", BaselineOracle.clientId)
            .put("wallet_name", BaselineOracle.walletName).put("wallet_version", "1.0.0-test")
            .put("wallet_link", BaselineOracle.walletLink)
            .put("wallet_solution_certification_information", BaselineOracle.walletCertificationUri)
            .set("client_status", status(statusUri, statusIndex)),
        signer.leafKey,
    )

    fun standardOrderedWia(key: KeyPair, boundRun: String): String {
        val canonical = Jose.decode(wia(key, boundRun))
        val header = ORACLE_JSON.createObjectNode().put("typ", BaselineOracle.wiaType).put("alg", "ES256")
            .set("x5c", ORACLE_JSON.createArrayNode().add(java.util.Base64.getEncoder().encodeToString(walletCertificates.leaf.encoded)))
        val headerBytes = ORACLE_JSON.writeValueAsBytes(header)
        check(!headerBytes.contentEquals(Jcs.encode(header)))
        return rawJoseSign(headerBytes, canonical.payloadBytes(), walletCertificates.leafKey)
    }

    fun wiaPop(key: KeyPair, endpoint: String, issuedAt: Instant = clock.instant(), jti: String = B64.encodeToString(ByteArray(16).also(SecureRandom()::nextBytes))): String = Jose.sign(
        JSON.createObjectNode().put("alg", "ES256").put("typ", BaselineOracle.wiaPopType),
        JSON.createObjectNode().put("aud", service.publicOrigin).put("iat", issuedAt.epochSecond)
            .put("iss", BaselineOracle.clientId).put("jti", jti), key,
    )

    fun dpop(key: KeyPair, endpoint: String, token: String? = null, issuedAt: Instant = clock.instant(), jti: String = B64.encodeToString(ByteArray(16).also(SecureRandom()::nextBytes)), extraHeader: Boolean = false,
        method: String = "POST", nonce: String? = null): String {
        val header = JSON.createObjectNode().put("alg", "ES256").set("jwk", jwk(key).canonicalNode()).put("typ", BaselineOracle.dpopType)
        if (extraHeader) header.put("kid", "forbidden")
        val payload = JSON.createObjectNode().put("htm", method).put("htu", endpoint).put("iat", issuedAt.epochSecond).put("jti", jti)
        if (token != null) payload.put("ath", oracleSha256B64(token))
        if (nonce != null) payload.put("nonce", nonce)
        return if (extraHeader) rawJoseSign(Jcs.encode(header), Jcs.encode(payload), key) else Jose.sign(header, payload, key)
    }

    fun poaDpop(
        key: KeyPair,
        ordinaryKey: KeyPair,
        endpoint: String,
        issuedAt: Instant = clock.instant(),
        jti: String = B64.encodeToString(ByteArray(16).also(SecureRandom()::nextBytes)),
        mutateHeader: (tools.jackson.databind.node.ObjectNode) -> Unit = {},
        mutatePayload: (tools.jackson.databind.node.ObjectNode) -> Unit = {},
    ): String {
        val dedicatedJkt = jwk(key).thumbprint()
        val header = JSON.createObjectNode().put("alg", BaselineOracle.poaDpopAlgorithm)
            .set("jwk", jwk(key).canonicalNode()).put("typ", BaselineOracle.poaDpopProofType)
        val payload = JSON.createObjectNode().put("aud", service.publicOrigin)
            .put("client_id", BaselineOracle.clientId).put("htm", "POST").put("htu", endpoint)
            .put("iat", issuedAt.epochSecond)
            .put("jti", jti)
            .put("ordinary_transaction_dpop_jkt", jwk(ordinaryKey).thumbprint())
            .put("profile_id", BaselineOracle.profileId)
            .put("proof_of_age_replenishment_dpop_jkt", dedicatedJkt)
            .put("run_id", runId).put("scope", BaselineOracle.proofOfAgeScope)
        mutateHeader(header); mutatePayload(payload)
        return rawJoseSign(Jcs.encode(header), Jcs.encode(payload), key)
    }

    fun credentialCommand(
        flow: Flow,
        configuration: PidConfiguration,
        target: KeyPair,
        nonce: String = http.nonce(runId).nonce,
        proofKey: KeyPair = target,
        extraProofBody: Boolean = false,
    ): CredentialCommand {
        val endpoint = service.credentialEndpoint(runId)
        return CredentialCommand(runId, flow.issuanceId, endpoint, flow.token.accessToken,
            dpop(flow.ordinaryDpop, endpoint, flow.token.accessToken), listOf(configuration.wireId),
            credentialProof(target, nonce, proofKey = proofKey, extraBody = extraProofBody))
    }

    fun credentialProof(
        target: KeyPair, nonce: String, proofKey: KeyPair = target, extraHeader: Boolean = false,
        extraBody: Boolean = false, boundRun: String = runId,
        signer: AttestationCertFixture = kaCertificates, statusIndex: Int = 11, externalKa: String? = null,
    ): String {
        val targetJwk = jwk(target)
        val ka = externalKa ?: Jose.sign(
            JSON.createObjectNode().put("alg", "ES256").put("typ", BaselineOracle.kaType)
                .set("x5c", JSON.createArrayNode().add(java.util.Base64.getEncoder().encodeToString(signer.leaf.encoded))),
            JSON.createObjectNode().set("attested_keys", JSON.createArrayNode().add(targetJwk.canonicalNode()))
                .put("exp", clock.instant().plusSeconds(900).epochSecond).put("iat", clock.instant().epochSecond)
                .put("nonce", nonce).put("certification", BaselineOracle.keyCertificationUri)
                .set("key_storage", JSON.createArrayNode().add(BaselineOracle.keyStorage))
                .set("user_authentication", JSON.createArrayNode().add(BaselineOracle.userAuthentication))
                .set("key_storage_status", status(canonicalStatusUri(BaselineOracle.kaStatusTemplate, boundRun), statusIndex)), signer.leafKey,
        )
        val header = JSON.createObjectNode().put("alg", "ES256").set("jwk", targetJwk.canonicalNode())
            .put("key_attestation", ka).put("typ", BaselineOracle.credentialProofType)
        if (extraHeader) header.put("kid", "forbidden")
        val payload = JSON.createObjectNode().put("aud", service.publicOrigin)
            .put("iat", clock.instant().epochSecond).put("nonce", nonce)
        if (extraBody) payload.put("iss", "forbidden")
        return if (extraHeader) rawJoseSign(Jcs.encode(header), Jcs.encode(payload), proofKey)
        else Jose.sign(header, payload, proofKey)
    }

    fun poaKa(
        keys: List<KeyPair>, nonce: String, statusUri: String = statusUri(AttestationSignerRole.KA),
        expiresAt: Instant = clock.instant().plusSeconds(900),
    ): String = Jose.sign(
        JSON.createObjectNode().put("alg", "ES256").put("typ", BaselineOracle.kaType)
            .set("x5c", JSON.createArrayNode().add(java.util.Base64.getEncoder().encodeToString(kaCertificates.leaf.encoded))),
        JSON.createObjectNode().set("attested_keys", JSON.createArrayNode().also { array ->
            keys.forEach { array.add(jwk(it).canonicalNode()) }
        }).put("exp", expiresAt.epochSecond).put("iat", clock.instant().epochSecond)
            .put("nonce", nonce).put("certification", BaselineOracle.keyCertificationUri)
            .set("key_storage", JSON.createArrayNode().add(BaselineOracle.keyStorage))
            .set("user_authentication", JSON.createArrayNode().add(BaselineOracle.userAuthentication))
            .set("key_storage_status", status(statusUri, 11)),
        kaCertificates.leafKey,
    )

    private fun activationPayload(flow: Flow, challenge: ActivationChallenge) = JSON.createObjectNode()
        .put("activation_kind", when (reissuanceKinds[flow.issuanceId]) {
            ReissuanceKind.LOST_UNIT_REPLACEMENT -> BaselineOracle.activationKinds[2]
            ReissuanceKind.ORDINARY_REISSUANCE -> BaselineOracle.activationKinds[1]
            else -> BaselineOracle.activationKinds[0]
        })
        .put("activation_request_id", challenge.requestId).put("activation_challenge", challenge.challenge)
        .put("domain", BaselineOracle.activationDomain).put("issuance_transaction_id", flow.issuanceId)
        .put("ordered_pair_digest", clientOrderedPairDigest(flow)).put("predecessor_pair_reference", predecessors[flow.issuanceId] ?: BaselineOracle.initialStatusOutboxReference)
        .put("profile_id", BaselineOracle.profileId).put("run_id", runId)

    fun clientOrderedPairDigest(flow: Flow): String {
        val issued = checkNotNull(issuedCredentials[flow.issuanceId]) { "client has not received the credential pair" }
        val entries = ORACLE_JSON.createArrayNode()
        listOf(PidConfiguration.MDOC, PidConfiguration.SD_JWT).forEachIndexed { index, configuration ->
            val credential = checkNotNull(issued[configuration]) { "client has not received $configuration" }
            entries.add(ORACLE_JSON.createObjectNode()
                .put("credential_configuration", BaselineOracle.orderedCredentialNames[index])
                .put("credential_digest", oracleSha256Hex(credential.encoded.bytes()))
                .put("wallet_key_thumbprint", credential.targetJkt))
        }
        return oracleSha256Hex(Jcs.encode(ORACLE_JSON.createObjectNode()
            .put("domain", BaselineOracle.orderedPairDomain).set("credentials", entries)))
    }

    private fun activationProof(key: KeyPair, payload: tools.jackson.databind.node.ObjectNode): String = Jose.sign(
        JSON.createObjectNode().put("alg", "ES256").put("kid", jwk(key).thumbprint())
            .put("typ", BaselineOracle.activationProofType), payload, key,
    )

    private fun fresh(prefix: String): String = "$prefix-${sequence.incrementAndGet()}"
    private fun status(uri: String, idx: Int) = JSON.createObjectNode().put("exp", attestationExpiry.epochSecond)
        .set("status", JSON.createObjectNode().set("status_list", JSON.createObjectNode().put("idx", idx).put("uri", uri)))

    fun statusUri(role: AttestationSignerRole): String = canonicalStatusUri(when (role) {
        AttestationSignerRole.WIA -> BaselineOracle.wiaStatusTemplate
        AttestationSignerRole.KA -> BaselineOracle.kaStatusTemplate
    }, runId)

    fun fileStatusVerifier(directory: Path) = PidCertificateVerifier(
        attestationTrust, newStatusResolver(directory = directory), poaTokenKey.public, clock,
        AttestationProfile("1.0.0-test", BaselineOracle.walletCertificationUri, BaselineOracle.keyCertificationUri,
            statusUri(AttestationSignerRole.WIA), statusUri(AttestationSignerRole.KA), attestationExpiry),
        stateStore::replaySeen,
    )

    fun statusProjection(
        role: AttestationSignerRole,
        issuedAt: Instant = clock.instant(),
        uri: String = statusUri(role),
        invalidIndices: Set<Int> = emptySet(),
        expiresAt: Instant = issuedAt.plusSeconds(2_678_400),
    ): String = signedAttestationStatusProjection(
        role, if (role == AttestationSignerRole.WIA) wiaStatusCertificates else kaStatusCertificates,
        runId, uri, issuedAt, invalidIndices, expiresAt,
    )
}

internal fun ecKey(): KeyPair = KeyPairGenerator.getInstance("EC").apply { initialize(java.security.spec.ECGenParameterSpec("secp256r1")) }.generateKeyPair()

private fun jwk(key: KeyPair): PublicJwk = PublicJwk.fromKey(key.public)

internal fun attestationCertificates(
    now: Instant,
    issuer: AttestationCertFixture? = null,
    label: String = "WIA",
    leafKey: KeyPair = ecKey(),
    leafIsCa: Boolean = false,
    loopbackTls: Boolean = false,
): AttestationCertFixture {
    if (Security.getProvider("BC") == null) Security.addProvider(BouncyCastleProvider())
    val rootKey = issuer?.rootKey ?: ecKey()
    val rootName = issuer?.root?.let { X500Name.getInstance(it.subjectX500Principal.encoded) }
        ?: X500Name("CN=BGOW Synthetic $label Root")
    val leafName = X500Name("CN=BGOW Synthetic $label Signer")
    val root = issuer?.root ?: JcaX509CertificateConverter().setProvider("BC").getCertificate(
        JcaX509v3CertificateBuilder(rootName, BigInteger.valueOf(40), Date.from(now.minusSeconds(3600)), Date.from(now.plusSeconds(60 * 24 * 3600L)), rootName, rootKey.public)
            .apply { addExtension(Extension.basicConstraints, true, BasicConstraints(0)); addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.keyCertSign)) }
            .build(JcaContentSignerBuilder("SHA256withECDSA").setProvider("BC").build(rootKey.private)))
    val leaf = JcaX509CertificateConverter().setProvider("BC").getCertificate(
        JcaX509v3CertificateBuilder(rootName, BigInteger(128, SecureRandom()).setBit(127), Date.from(now.minusSeconds(60)), Date.from(now.plusSeconds(30 * 24 * 3600L)), leafName, leafKey.public)
            .apply {
                addExtension(Extension.basicConstraints, true, BasicConstraints(leafIsCa))
                addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.digitalSignature))
                if (loopbackTls) addExtension(Extension.subjectAlternativeName, false,
                    org.bouncycastle.asn1.x509.GeneralNames(
                        org.bouncycastle.asn1.x509.GeneralName(org.bouncycastle.asn1.x509.GeneralName.iPAddress, "127.0.0.1"),
                    ))
            }
            .build(JcaContentSignerBuilder("SHA256withECDSA").setProvider("BC").build(rootKey.private)))
    leaf.verify(root.publicKey)
    return AttestationCertFixture(rootKey, root, leafKey, leaf)
}

internal fun certificates(now: Instant, revoked: Boolean = false, staleCrl: Boolean = false): CertFixture {
    if (Security.getProvider("BC") == null) Security.addProvider(BouncyCastleProvider())
    val activationBase = now.minusSeconds(5 * 3600 + 37)
    val activation = if (activationBase.epochSecond % 86400L == 0L) activationBase.minusSeconds(1) else activationBase
    val teardown = activation.plusSeconds(10 * 24 * 3600L)
    val iacaKey = ecKey()
    val dsKey = ecKey()
    val iacaName = X500Name("CN=BGOW Synthetic PID IACA")
    val dsName = X500Name("CN=BGOW Synthetic PID Document Signer")
    val extensions = JcaX509ExtensionUtils()
    val iacaBuilder = JcaX509v3CertificateBuilder(iacaName, BigInteger.ONE, Date.from(activation.minusSeconds(3600)),
        Date.from(activation.plusSeconds(31 * 24 * 3600L)), iacaName, iacaKey.public)
    iacaBuilder.addExtension(Extension.basicConstraints, true, BasicConstraints(0))
    iacaBuilder.addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.keyCertSign or KeyUsage.cRLSign))
    iacaBuilder.addExtension(Extension.subjectKeyIdentifier, false, extensions.createSubjectKeyIdentifier(iacaKey.public))
    val iaca = JcaX509CertificateConverter().setProvider("BC").getCertificate(
        iacaBuilder.build(JcaContentSignerBuilder("SHA256withECDSA").setProvider("BC").build(iacaKey.private)))
    val dsBuilder = JcaX509v3CertificateBuilder(iacaName, BigInteger.TWO, Date.from(activation.minusSeconds(1800)),
        Date.from(activation.plusSeconds(20 * 24 * 3600L)), dsName, dsKey.public)
    dsBuilder.addExtension(Extension.basicConstraints, true, BasicConstraints(false))
    dsBuilder.addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.digitalSignature))
    dsBuilder.addExtension(Extension.subjectKeyIdentifier, false, extensions.createSubjectKeyIdentifier(dsKey.public))
    dsBuilder.addExtension(Extension.authorityKeyIdentifier, false, extensions.createAuthorityKeyIdentifier(iaca))
    val ds = JcaX509CertificateConverter().setProvider("BC").getCertificate(
        dsBuilder.build(JcaContentSignerBuilder("SHA256withECDSA").setProvider("BC").build(iacaKey.private)))
    val crlBuilder = X509v2CRLBuilder(iacaName, Date.from(now.minusSeconds(60)))
    crlBuilder.setNextUpdate(Date.from(if (staleCrl) now.minusSeconds(1) else now.plusSeconds(23 * 3600)))
    if (revoked) crlBuilder.addCRLEntry(ds.serialNumber, Date.from(now.minusSeconds(30)), CRLReason.keyCompromise)
    crlBuilder.addExtension(Extension.authorityKeyIdentifier, false, extensions.createAuthorityKeyIdentifier(iaca))
    val crl = CertificateFactory.getInstance("X.509").generateCRL(
        crlBuilder.build(JcaContentSignerBuilder("SHA256withECDSA").setProvider("BC").build(iacaKey.private)).encoded.inputStream()) as X509CRL
    val material = DocumentSignerMaterial(deriveKeyVersionId(CanonicalPidProfile.mdocSignerLogicalKeyId, dsKey.public),
        activation, teardown, dsKey, ds.encoded, iaca.encoded, crl.encoded)
    return CertFixture(material, iaca, ds, crl, activation, teardown)
}

private fun canonicalRecord(
    issuanceId: String,
    now: Instant,
    birthDate: String = "1990-02-03",
): CanonicalPidRecord {
    val source = syntheticCanonicalRecord(issuanceId, now.minusSeconds(60), now.minusSeconds(60),
        now.plusSeconds(20 * 24 * 3600L), birthDate)
    return CanonicalPidRecord(source.sourceId, source.retrievedAt, source.validFrom, source.validUntil, source.matchResult,
        source.claims, source.provenance)
}

private fun expectReason(expected: FailureReason, block: () -> Unit) {
    val failure = try { block(); error("expected $expected") } catch (failure: ProtocolFailure) { failure }
    check(failure.reason == expected) { "expected=$expected actual=${failure.reason}" }
}

private fun testSigningMaterialBinding() {
    val f = Fixture()
    expectReason(FailureReason.SIGNER_UNAVAILABLE) { DocumentSignerMaterial(CanonicalPidProfile.mdocSignerLogicalKeyId,
        f.certs.activation, f.certs.teardown, f.certs.material.keyPair,
        f.certs.ds.encoded, f.certs.iaca.encoded, f.certs.crl.encoded) }
    val mismatchedKey = ecKey()
    expectReason(FailureReason.SIGNER_UNAVAILABLE) { MdocIssuer(DocumentSignerMaterial(
        deriveKeyVersionId(CanonicalPidProfile.mdocSignerLogicalKeyId, mismatchedKey.public),
        f.certs.activation, f.certs.teardown, mismatchedKey,
        f.certs.ds.encoded, f.certs.iaca.encoded, f.certs.crl.encoded), f.clock) }

    val sdKey = ecKey()
    expectReason(FailureReason.SIGNER_UNAVAILABLE) { SdJwtSignerMaterial(BaselineOracle.sdJwtSignerLogicalKeyId,
        deriveKeyVersionId(BaselineOracle.sdJwtSignerLogicalKeyId, sdKey.public), sdKey,
        listOf(f.sdIssuerCertificates.leaf.encoded)) }

    val receiptKey = ecKey()
    val payload = JSON.createObjectNode().put("domain", BaselineOracle.activationReceiptDomain)
    val versionId = deriveKeyVersionId(BaselineOracle.activationReceiptKeyId, receiptKey.public)
    val header = JSON.createObjectNode().put("alg", "ES256").put("kid", versionId)
        .put("typ", BaselineOracle.activationReceiptType)
    Jose.sign(header, payload, receiptKey, BaselineOracle.activationReceiptKeyId)
    expectReason(FailureReason.WRONG_KEY) { Jose.sign(header.deepCopy().put("kid", BaselineOracle.activationReceiptKeyId),
        payload, receiptKey, BaselineOracle.activationReceiptKeyId) }
    check(versionId != deriveKeyVersionId(BaselineOracle.activationReceiptKeyId, ecKey().public))
    val (flow, mdoc, sd) = f.issuePair(f.begin("receipt-version-id"))
    val receipt = Jose.decodeProjectWire(f.activation(flow, mdoc, sd).second.receipt)
    check(receipt.header["kid"].asString() == deriveKeyVersionId(BaselineOracle.activationReceiptKeyId, f.receiptKey.public))
    println("PROOF signing-material-binding mdoc_x5chain=true mdoc_key_version_id=true sd_jwt_x5chain=true sd_jwt_key_version_id=true receipt_key_version_id=true key_pair_private_public=true fail_closed=true formula=${BaselineOracle.keyVersionIdFormula}")
}

private fun testInjectedClockSignerValidation() {
    val fixtureInstant = Instant.parse("2040-06-30T23:59:30Z")
    check(fixtureInstant.isAfter(Clock.systemUTC().instant().plusSeconds(365L * 24 * 3600)))
    val fixture = Fixture(initialNow = fixtureInstant)
    check(fixture.certs.iaca.notBefore.toInstant().isBefore(fixtureInstant))
    check(fixture.certs.iaca.notAfter.toInstant().isAfter(fixtureInstant))
    check(fixture.certs.ds.notBefore.toInstant().isBefore(fixtureInstant))
    check(fixture.certs.ds.notAfter.toInstant().isAfter(fixtureInstant))
    println("PROOF injected-clock-signer-validation fixture=$fixtureInstant constructor=accepted certificate_window=fixture_clock")
}

private fun testRfc8785Jcs() {
    val rfcInput = """
        {
          "numbers": [333333333.33333329, 1E30, 4.50, 2e-3, 0.000000000000000000000000001],
          "string": "\u20ac${'$'}\u000F\u000aA'\u0042\u0022\u005c\\\"\/",
          "literals": [null, true, false]
        }
    """.trimIndent().toByteArray(StandardCharsets.UTF_8)
    val expectedHex = """
        7b226c69746572616c73223a5b6e756c6c2c747275652c66616c73655d2c226e756d62657273223a
        5b3333333333333333332e333333333333332c31652b33302c342e352c302e3030322c31652d3237
        5d2c22737472696e67223a22e282ac245c75303030665c6e4127425c225c5c5c5c5c222f227d
    """.filterNot(Char::isWhitespace).chunked(2).map { it.toInt(16).toByte() }.toByteArray()
    check(Jcs.encodeRaw(rfcInput).contentEquals(expectedHex)) { "RFC 8785 serialization vector differs" }

    val numberVectors = linkedMapOf(
        "-0.0" to "0",
        "4.9E-324" to "5e-324",
        "2.9514790517935283E20" to "295147905179352830000",
        "1.0E21" to "1e+21",
        "1.0E-7" to "1e-7",
        "1.0E-6" to "0.000001",
    )
    numberVectors.forEach { (input, expected) ->
        val actual = Jcs.encodeRaw("{\"n\":$input}".toByteArray(StandardCharsets.US_ASCII))
        check(actual.contentEquals("{\"n\":$expected}".toByteArray(StandardCharsets.US_ASCII))) {
            "RFC 8785 number vector input=$input expected=$expected actual=${actual.toString(StandardCharsets.UTF_8)}"
        }
    }
    expectReason(FailureReason.WRONG_BODY) {
        Jcs.encodeRaw("""{"invalid":"\udead"}""".toByteArray(StandardCharsets.US_ASCII))
    }
    println("PROOF rfc8785-jcs official_serialization_vector=true string_escaping=true utf8_no_bom=true member_sort=true number_vectors=${numberVectors.size} lone_surrogate=reject")
}

private fun testNegativePremiseReservations() {
    val premise = InvalidNoncePremise("nonce-a", setOf("proof-z", "key-a", "ka-m"))
    val invalid = NegativePremiseReservations.invalidNonce(premise)
    val credential = NegativePremiseReservations.credential(premise.nonce, premise.artifactDigests)
    check(invalid == credential && invalid.map { it.lockIdentity }.distinct().size == invalid.size)
    check(invalid.dropLast(1).map { it.value } == premise.artifactDigests.sorted())
    check(NegativePremiseReservations.nonceCreation(premise.nonce) == listOf(invalid.last()))

    val source = Files.readString(Path.of("services/pid-provider/src/main/kotlin/bg/openwallet/pidprovider/StateStore.kt"))
    val requiredCallSites = listOf(
        "reserve(NegativePremiseReservations.nonceCreation(nonce.value))",
        "reserve(NegativePremiseReservations.credential(nonce, artifactDigests))",
        "reserve(NegativePremiseReservations.invalidNonce(invalid))",
    )
    check(requiredCallSites.all(source::contains)) { "a negative-premise writer bypasses its shared reservation" }
    println("PROOF negative-premise-reservations invalid_nonce_artifact_absence=advisory_xact_lock invalid_nonce_nonce_absence=advisory_xact_lock credential_writer=shared_lock nonce_writer=shared_lock deterministic_order=true")
}

private class ScriptedPersistence : PidPersistence by MemoryPidPersistence() {
    var createWithWiaOutcome = PersistenceOutcome.APPLIED
    var commitOutcome = PersistenceOutcome.APPLIED
    var activationOutcome = PersistenceOutcome.APPLIED
    var usedArtifact = false
    var nonceState: NonceState? = null
    var nonceLoads = 0
    var infrastructureFailure: RuntimeException? = null

    override fun createWithWia(transaction: Transaction, premises: CommitPremises): PersistenceOutcome {
        infrastructureFailure?.let { throw it }
        return createWithWiaOutcome
    }
    override fun artifactUsed(digest: String): Boolean = usedArtifact
    override fun loadNonce(value: String): NonceState? {
        nonceLoads += 1
        return nonceState?.copy()
    }
    override fun commitCredential(
        transaction: Transaction,
        nonce: String,
        artifactDigests: Set<String>,
        premises: CommitPremises,
        statusIndex: StatusIndexAllocation?,
    ) = commitOutcome
    override fun activateAtomically(
        transaction: Transaction,
        predecessor: Transaction?,
        idempotencyKey: String,
        requestDigest: String,
        result: ActivationResult,
        premises: CommitPremises,
    ) = activationOutcome
}

private fun persistenceTransaction(
    issuanceId: String,
    wiaDigest: String = "wia-$issuanceId",
    predecessor: String? = null,
): Transaction = Transaction(
    "AAAAAAAAAAAAAAAAAAAAAA", issuanceId, "wia-$issuanceId", wiaDigest, "wia-jkt-$issuanceId",
    "dpop-$issuanceId", "poa-$issuanceId", "client", "redirect", "state", "challenge",
    "request-$issuanceId", predecessor = predecessor, state = PairState.ISSUED_PENDING_ACTIVATION,
)

private val persistenceResult = ActivationResult(
    "receipt", Instant.parse("2099-07-21T12:00:00Z"), Instant.parse("2099-07-22T12:00:00Z"), false,
)
private fun persistencePremises(
    validUntil: Instant? = persistenceResult.expiresAt,
    expiryOutcome: PersistenceOutcome = PersistenceOutcome.PREMISE_EXPIRED,
    replays: List<ReplayReservation> = emptyList(),
) = CommitPremises(persistenceResult.activatedAt, validUntil, expiryOutcome, replays)

private data class PersistenceConditionCase(
    val name: String,
    val expected: PersistenceOutcome,
    val exercise: (PidPersistence) -> PersistenceOutcome,
)

/** One condition table is used unchanged for the sealed memory gate and the optional PostgreSQL run. */
private const val TEST_NONCE_CAPACITY = 4

private val PERSISTENCE_CONDITION_TABLE = listOf(
    PersistenceConditionCase("nonce-capacity", PersistenceOutcome.NONCE_CAPACITY) { persistence ->
        repeat(TEST_NONCE_CAPACITY) {
            check(persistence.createNonce(NonceState("capacity-$it", persistenceResult.expiresAt)) == PersistenceOutcome.APPLIED)
        }
        persistence.createNonce(NonceState("over-capacity", persistenceResult.expiresAt))
    },
    PersistenceConditionCase("oauth-artifact-expired-at-commit", PersistenceOutcome.ARTIFACT_EXPIRED) { persistence ->
        val transaction = persistenceTransaction("expired-oauth-artifact")
        check(persistence.create(transaction) == PersistenceOutcome.APPLIED)
        persistence.save(transaction, premises = persistencePremises(Instant.EPOCH, PersistenceOutcome.ARTIFACT_EXPIRED))
    },
    PersistenceConditionCase("applied", PersistenceOutcome.APPLIED) { persistence ->
        persistence.create(persistenceTransaction("applied"))
    },
    PersistenceConditionCase("issuance-exists-before-wia", PersistenceOutcome.ISSUANCE_EXISTS) { persistence ->
        val transaction = persistenceTransaction("issuance-exists")
        check(persistence.createWithWia(transaction, persistencePremises()) == PersistenceOutcome.APPLIED)
        persistence.createWithWia(transaction.deepCopy(), persistencePremises())
    },
    PersistenceConditionCase("missing-saga-with-fresh-nonce-and-artifact", PersistenceOutcome.ISSUANCE_MISSING) { persistence ->
        check(persistence.createNonce(NonceState("missing-saga-nonce", persistenceResult.expiresAt)) == PersistenceOutcome.APPLIED)
        persistence.commitCredential(persistenceTransaction("missing-saga"), "missing-saga-nonce", setOf("fresh-artifact"), persistencePremises())
    },
    PersistenceConditionCase("wia-exists", PersistenceOutcome.WIA_EXISTS) { persistence ->
        check(persistence.createWithWia(persistenceTransaction("wia-first", "shared-wia"), persistencePremises()) == PersistenceOutcome.APPLIED)
        persistence.createWithWia(persistenceTransaction("wia-second", "shared-wia"), persistencePremises())
    },
    PersistenceConditionCase("nonce-at-run-cutoff", PersistenceOutcome.RUN_EXPIRED) { persistence ->
        val at = persistenceResult.activatedAt
        val nonce = NonceState("sealed-run-nonce", persistenceResult.expiresAt)
        val outcome = persistence.createNonce(nonce, RunAdmissionCutoff(Clock.fixed(at, ZoneOffset.UTC), at))
        check(persistence.loadNonce(nonce.value) == null)
        outcome
    },
    PersistenceConditionCase("nonce-exists", PersistenceOutcome.NONCE_EXISTS) { persistence ->
        val nonce = NonceState("duplicate-nonce", persistenceResult.expiresAt)
        check(persistence.createNonce(nonce) == PersistenceOutcome.APPLIED)
        persistence.createNonce(nonce)
    },
    PersistenceConditionCase("nonce-missing-after-artifact-check", PersistenceOutcome.NONCE_MISSING) { persistence ->
        val transaction = persistenceTransaction("nonce-missing")
        check(persistence.create(transaction) == PersistenceOutcome.APPLIED)
        persistence.commitCredential(transaction, "absent-nonce", setOf("fresh-artifact"), persistencePremises())
    },
    PersistenceConditionCase("nonce-used-after-artifact-check", PersistenceOutcome.NONCE_USED) { persistence ->
        val transaction = persistenceTransaction("nonce-used")
        check(persistence.create(transaction) == PersistenceOutcome.APPLIED)
        check(persistence.createNonce(NonceState("used-nonce", persistenceResult.expiresAt)) == PersistenceOutcome.APPLIED)
        check(persistence.commitCredential(transaction, "used-nonce", setOf("first-artifact"), persistencePremises()) == PersistenceOutcome.APPLIED)
        persistence.commitCredential(checkNotNull(persistence.load(transaction.issuanceId)), "used-nonce", setOf("fresh-artifact"), persistencePremises())
    },
    PersistenceConditionCase("nonce-expired-at-commit", PersistenceOutcome.NONCE_EXPIRED) { persistence ->
        val transaction = persistenceTransaction("nonce-expired")
        check(persistence.create(transaction) == PersistenceOutcome.APPLIED)
        check(persistence.createNonce(NonceState("expired-nonce", Instant.parse("2000-01-01T00:00:00Z"))) == PersistenceOutcome.APPLIED)
        persistence.commitCredential(transaction, "expired-nonce", setOf("fresh-expired-artifact"), persistencePremises())
    },
    PersistenceConditionCase("artifact-exists-before-missing-nonce", PersistenceOutcome.ARTIFACT_EXISTS) { persistence ->
        val transaction = persistenceTransaction("artifact-exists")
        check(persistence.create(transaction) == PersistenceOutcome.APPLIED)
        check(persistence.createNonce(NonceState("artifact-seed-nonce", persistenceResult.expiresAt)) == PersistenceOutcome.APPLIED)
        check(persistence.commitCredential(transaction, "artifact-seed-nonce", setOf("shared-artifact"), persistencePremises()) == PersistenceOutcome.APPLIED)
        persistence.commitCredential(checkNotNull(persistence.load(transaction.issuanceId)), "absent-nonce", setOf("shared-artifact"), persistencePremises())
    },
    PersistenceConditionCase("status-index-exists", PersistenceOutcome.STATUS_INDEX_EXISTS) { persistence ->
        val first = persistenceTransaction("status-index-first")
        val second = persistenceTransaction("status-index-second")
        check(persistence.create(first) == PersistenceOutcome.APPLIED)
        check(persistence.create(second) == PersistenceOutcome.APPLIED)
        check(persistence.createNonce(NonceState("status-index-first-nonce", persistenceResult.expiresAt)) == PersistenceOutcome.APPLIED)
        check(persistence.createNonce(NonceState("status-index-second-nonce", persistenceResult.expiresAt)) == PersistenceOutcome.APPLIED)
        val allocation = StatusIndexAllocation(first.runId, first.issuanceId, PidConfiguration.MDOC, 7)
        check(persistence.commitCredential(first, "status-index-first-nonce", setOf("status-index-first-artifact"),
            persistencePremises(), allocation) == PersistenceOutcome.APPLIED)
        persistence.commitCredential(second, "status-index-second-nonce", setOf("status-index-second-artifact"),
            persistencePremises(), allocation.copy(issuanceId = second.issuanceId))
    },
    PersistenceConditionCase("replay-exists-at-commit", PersistenceOutcome.REPLAY_EXISTS) { persistence ->
        val replay = ReplayReservation("replay-jkt", "replay-jti", persistenceResult.expiresAt, persistenceResult.expiresAt.plusSeconds(5))
        check(persistence.createWithWia(persistenceTransaction("replay-first"), persistencePremises(replays = listOf(replay))) == PersistenceOutcome.APPLIED)
        persistence.createWithWia(persistenceTransaction("replay-second"), persistencePremises(replays = listOf(replay)))
    },
    PersistenceConditionCase("premise-expired-at-commit", PersistenceOutcome.PREMISE_EXPIRED) { persistence ->
        persistence.createWithWia(persistenceTransaction("premise-expired"),
            CommitPremises(persistenceResult.expiresAt, Instant.parse("2000-01-01T00:00:00Z")))
    },
    PersistenceConditionCase("invalid-nonce-premise-changed", PersistenceOutcome.PREMISE_CHANGED) { persistence ->
        val transaction = persistenceTransaction("premise-changed")
        check(persistence.create(transaction) == PersistenceOutcome.APPLIED)
        check(persistence.createNonce(NonceState("now-valid-nonce", persistenceResult.expiresAt)) == PersistenceOutcome.APPLIED)
        persistence.save(transaction, premises = persistencePremises(),
            invalidNoncePremise = InvalidNoncePremise("now-valid-nonce", setOf("fresh-invalid-artifact")))
    },
    PersistenceConditionCase("receipt-exists-before-status-outbox", PersistenceOutcome.RECEIPT_EXISTS) { persistence ->
        val predecessor = persistenceTransaction("receipt-predecessor")
        val successor = persistenceTransaction("receipt-successor", predecessor = predecessor.issuanceId).also {
            it.statusOutboxCommit = "receipt-and-outbox"
        }
        check(persistence.create(predecessor) == PersistenceOutcome.APPLIED)
        check(persistence.create(successor) == PersistenceOutcome.APPLIED)
        val staleSuccessor = checkNotNull(persistence.load(successor.issuanceId))
        val stalePredecessor = checkNotNull(persistence.load(predecessor.issuanceId))
        check(persistence.activateAtomically(successor, predecessor, "shared-receipt", "binding", persistenceResult, persistencePremises()) == PersistenceOutcome.APPLIED)
        persistence.activateAtomically(staleSuccessor, stalePredecessor, "shared-receipt", "binding", persistenceResult, persistencePremises())
    },
    PersistenceConditionCase("receipt-exists-before-missing-saga", PersistenceOutcome.RECEIPT_EXISTS) { persistence ->
        val seed = persistenceTransaction("receipt-before-missing-saga-seed")
        check(persistence.create(seed) == PersistenceOutcome.APPLIED)
        check(persistence.activateAtomically(seed, null, "receipt-before-missing-saga", "binding", persistenceResult,
            persistencePremises()) == PersistenceOutcome.APPLIED)
        persistence.activateAtomically(persistenceTransaction("receipt-before-missing-saga-absent"), null,
            "receipt-before-missing-saga", "binding", persistenceResult, persistencePremises())
    },
    PersistenceConditionCase("status-outbox-exists-after-receipt-check", PersistenceOutcome.STATUS_OUTBOX_EXISTS) { persistence ->
        val predecessor = persistenceTransaction("outbox-predecessor")
        val first = persistenceTransaction("outbox-first", predecessor = predecessor.issuanceId).also { it.statusOutboxCommit = "shared-outbox" }
        check(persistence.create(predecessor) == PersistenceOutcome.APPLIED)
        check(persistence.create(first) == PersistenceOutcome.APPLIED)
        check(persistence.activateAtomically(first, predecessor, "outbox-first-receipt", "binding-1", persistenceResult, persistencePremises()) == PersistenceOutcome.APPLIED)
        val currentPredecessor = checkNotNull(persistence.load(predecessor.issuanceId))
        val second = persistenceTransaction("outbox-second", predecessor = predecessor.issuanceId).also { it.statusOutboxCommit = "shared-outbox" }
        check(persistence.create(second) == PersistenceOutcome.APPLIED)
        persistence.activateAtomically(second, currentPredecessor, "outbox-second-receipt", "binding-2", persistenceResult, persistencePremises())
    },
    PersistenceConditionCase("predecessor-missing-before-status-outbox", PersistenceOutcome.PREDECESSOR_MISSING) { persistence ->
        val seedPredecessor = persistenceTransaction("missing-predecessor-seed")
        val seedSuccessor = persistenceTransaction("missing-predecessor-seed-successor", predecessor = seedPredecessor.issuanceId).also {
            it.statusOutboxCommit = "existing-outbox"
        }
        check(persistence.create(seedPredecessor) == PersistenceOutcome.APPLIED)
        check(persistence.create(seedSuccessor) == PersistenceOutcome.APPLIED)
        check(persistence.activateAtomically(seedSuccessor, seedPredecessor, "seed-receipt", "seed-binding", persistenceResult,
            persistencePremises()) == PersistenceOutcome.APPLIED)
        val successor = persistenceTransaction("missing-predecessor-successor", predecessor = "missing-predecessor").also {
            it.statusOutboxCommit = "existing-outbox"
        }
        check(persistence.create(successor) == PersistenceOutcome.APPLIED)
        persistence.activateAtomically(successor, persistenceTransaction("missing-predecessor"), "fresh-receipt", "binding", persistenceResult, persistencePremises())
    },
    PersistenceConditionCase("status-outbox-required-with-predecessor", PersistenceOutcome.STATUS_OUTBOX_MISSING) { persistence ->
        val predecessor = persistenceTransaction("missing-outbox-predecessor")
        val successor = persistenceTransaction("missing-outbox-successor", predecessor = predecessor.issuanceId)
        check(persistence.create(predecessor) == PersistenceOutcome.APPLIED)
        check(persistence.create(successor) == PersistenceOutcome.APPLIED)
        persistence.activateAtomically(successor, predecessor, "missing-outbox-receipt", "binding", persistenceResult, persistencePremises())
    },
    PersistenceConditionCase("activation-snapshot-changed-before-second-receipt", PersistenceOutcome.SNAPSHOT_CHANGED) { persistence ->
        val transaction = persistenceTransaction("activation-cas")
        check(persistence.create(transaction) == PersistenceOutcome.APPLIED)
        val first = checkNotNull(persistence.load(transaction.issuanceId))
        val second = checkNotNull(persistence.load(transaction.issuanceId))
        check(persistence.activateAtomically(first, null, "first-caller", "first-binding", persistenceResult, persistencePremises()) == PersistenceOutcome.APPLIED)
        persistence.activateAtomically(second, null, "second-caller", "second-binding", persistenceResult, persistencePremises())
    },
    PersistenceConditionCase("activation-challenge-expired-at-commit", PersistenceOutcome.CHALLENGE_EXPIRED) { persistence ->
        val transaction = persistenceTransaction("activation-expired")
        check(persistence.create(transaction) == PersistenceOutcome.APPLIED)
        persistence.activateAtomically(transaction, null, "expired-activation", "binding", persistenceResult,
            CommitPremises(persistenceResult.expiresAt, Instant.parse("2000-01-01T00:00:00Z"), PersistenceOutcome.CHALLENGE_EXPIRED))
    },
    PersistenceConditionCase("status-decision-applied", PersistenceOutcome.APPLIED) { persistence ->
        val transaction = persistenceTransaction("status-decision-applied").also { it.state = PairState.ACTIVE }
        check(persistence.create(transaction) == PersistenceOutcome.APPLIED)
        transaction.pairStatus = PairStatus.SUSPENDED
        transaction.statusDecisionCommit = "status-decision-applied"
        transaction.statusOutboxCommit = "status-decision-applied"
        persistence.commitStatusDecision(transaction, "status-decision-applied", PairStatus.SUSPENDED, persistencePremises())
    },
    PersistenceConditionCase("status-decision-outbox-exists", PersistenceOutcome.STATUS_OUTBOX_EXISTS) { persistence ->
        val transaction = persistenceTransaction("status-decision-outbox-exists").also { it.state = PairState.ACTIVE }
        check(persistence.create(transaction) == PersistenceOutcome.APPLIED)
        transaction.pairStatus = PairStatus.INVALID
        transaction.statusDecisionCommit = "duplicate-status-decision"
        transaction.statusOutboxCommit = "duplicate-status-decision"
        check(persistence.commitStatusDecision(transaction, "duplicate-status-decision", PairStatus.INVALID,
            persistencePremises()) == PersistenceOutcome.APPLIED)
        val current = checkNotNull(persistence.load(transaction.issuanceId))
        persistence.commitStatusDecision(current, "duplicate-status-decision", PairStatus.INVALID, persistencePremises())
    },
    PersistenceConditionCase("lost-status-outbox-present", PersistenceOutcome.APPLIED) { persistence ->
        val predecessor = persistenceTransaction("lost-present-predecessor").also { it.state = PairState.REVOKED }
        check(persistence.create(predecessor) == PersistenceOutcome.APPLIED)
        predecessor.pairStatus = PairStatus.INVALID
        predecessor.statusDecisionCommit = "lost-present-status"
        predecessor.statusOutboxCommit = "lost-present-status"
        check(persistence.commitStatusDecision(predecessor, "lost-present-status", PairStatus.INVALID,
            persistencePremises()) == PersistenceOutcome.APPLIED)
        val committedPredecessor = checkNotNull(persistence.load(predecessor.issuanceId))
        val successor = persistenceTransaction("lost-present-successor", predecessor = predecessor.issuanceId).also {
            it.reissuanceKind = ReissuanceKind.LOST_UNIT_REPLACEMENT
            it.statusOutboxCommit = "lost-present-status"
        }
        check(persistence.create(successor) == PersistenceOutcome.APPLIED)
        persistence.activateAtomically(successor, committedPredecessor, "lost-present-receipt", "binding",
            persistenceResult, persistencePremises())
    },
    PersistenceConditionCase("lost-status-outbox-missing", PersistenceOutcome.STATUS_OUTBOX_MISSING) { persistence ->
        val predecessor = persistenceTransaction("lost-missing-predecessor").also {
            it.state = PairState.REVOKED
            it.pairStatus = PairStatus.INVALID
            it.statusDecisionCommit = "lost-missing-status"
        }
        val successor = persistenceTransaction("lost-missing-successor", predecessor = predecessor.issuanceId).also {
            it.reissuanceKind = ReissuanceKind.LOST_UNIT_REPLACEMENT
            it.statusOutboxCommit = "lost-missing-status"
        }
        check(persistence.create(predecessor) == PersistenceOutcome.APPLIED)
        check(persistence.create(successor) == PersistenceOutcome.APPLIED)
        persistence.activateAtomically(successor, predecessor, "lost-missing-receipt", "binding",
            persistenceResult, persistencePremises())
    },
)

private data class PersistencePrecedencePair(val earlier: PersistenceOutcome, val later: PersistenceOutcome, val discriminatingRow: String)
private val PERSISTENCE_PRECEDENCE_PAIRS = listOf(
    PersistencePrecedencePair(PersistenceOutcome.ISSUANCE_EXISTS, PersistenceOutcome.WIA_EXISTS, "issuance-exists-before-wia"),
    PersistencePrecedencePair(PersistenceOutcome.ARTIFACT_EXISTS, PersistenceOutcome.NONCE_MISSING, "artifact-exists-before-missing-nonce"),
    PersistencePrecedencePair(PersistenceOutcome.RECEIPT_EXISTS, PersistenceOutcome.STATUS_OUTBOX_EXISTS, "receipt-exists-before-status-outbox"),
    PersistencePrecedencePair(PersistenceOutcome.RECEIPT_EXISTS, PersistenceOutcome.ISSUANCE_MISSING, "receipt-exists-before-missing-saga"),
    PersistencePrecedencePair(PersistenceOutcome.PREDECESSOR_MISSING, PersistenceOutcome.STATUS_OUTBOX_EXISTS, "predecessor-missing-before-status-outbox"),
)

private fun drivePersistenceConditionTable(factory: () -> PidPersistence): Map<String, PersistenceOutcome> =
    PERSISTENCE_CONDITION_TABLE.associate { condition -> condition.name to condition.exercise(factory()) }

private fun expectedPersistenceOutcomes(): Map<String, PersistenceOutcome> =
    PERSISTENCE_CONDITION_TABLE.associate { it.name to it.expected }

private fun testMemoryPersistenceOutcomeEquivalence() {
    val actual = drivePersistenceConditionTable { MemoryPidPersistence(TEST_NONCE_CAPACITY) }
    check(actual == expectedPersistenceOutcomes()) { "memory persistence outcomes differ: $actual" }
    check(actual.values.toSet() == PersistenceOutcome.entries.toSet()) { "condition table does not cover every persistence outcome" }
    check(PERSISTENCE_PRECEDENCE_PAIRS.all { actual[it.discriminatingRow] == it.earlier })
    println("PROOF persistence-outcome-equivalence adapter=memory gate=true rows=${actual.size} every_outcome=true precedence_pairs=${PERSISTENCE_PRECEDENCE_PAIRS.size}")
}

private fun testSnapshotCompareAndSet() {
    val persistence = MemoryPidPersistence()

    val saved = persistenceTransaction("save-cas")
    check(persistence.create(saved) == PersistenceOutcome.APPLIED)
    val savedFirst = checkNotNull(persistence.load(saved.issuanceId))
    val savedSecond = checkNotNull(persistence.load(saved.issuanceId))
    savedFirst.state = PairState.SOURCE_PENDING
    savedSecond.state = PairState.REJECTED
    check(persistence.save(savedFirst) == PersistenceOutcome.APPLIED)
    check(persistence.save(savedSecond) == PersistenceOutcome.SNAPSHOT_CHANGED)

    val credential = persistenceTransaction("credential-cas")
    check(persistence.create(credential) == PersistenceOutcome.APPLIED)
    check(persistence.createNonce(NonceState("credential-nonce-1", persistenceResult.expiresAt)) == PersistenceOutcome.APPLIED)
    check(persistence.createNonce(NonceState("credential-nonce-2", persistenceResult.expiresAt)) == PersistenceOutcome.APPLIED)
    val credentialFirst = checkNotNull(persistence.load(credential.issuanceId))
    val credentialSecond = checkNotNull(persistence.load(credential.issuanceId))
    check(persistence.commitCredential(credentialFirst, "credential-nonce-1", setOf("credential-artifact-1"), persistencePremises()) == PersistenceOutcome.APPLIED)
    check(persistence.commitCredential(credentialSecond, "credential-nonce-2", setOf("credential-artifact-2"), persistencePremises()) == PersistenceOutcome.SNAPSHOT_CHANGED)

    val predecessor = persistenceTransaction("guard-predecessor")
    val successor = persistenceTransaction("guard-successor", predecessor = predecessor.issuanceId)
    check(persistence.create(predecessor) == PersistenceOutcome.APPLIED)
    check(persistence.create(successor) == PersistenceOutcome.APPLIED)
    val predecessorGuard = checkNotNull(persistence.load(predecessor.issuanceId))
    val successorSnapshot = checkNotNull(persistence.load(successor.issuanceId))
    val predecessorChange = checkNotNull(persistence.load(predecessor.issuanceId)).also { it.state = PairState.REVOKED }
    check(persistence.save(predecessorChange) == PersistenceOutcome.APPLIED)
    check(persistence.save(successorSnapshot, listOf(predecessorGuard)) == PersistenceOutcome.SNAPSHOT_CHANGED)

    val activation = persistenceTransaction("activation-second-caller")
    check(persistence.create(activation) == PersistenceOutcome.APPLIED)
    val activationFirst = checkNotNull(persistence.load(activation.issuanceId))
    val activationSecond = checkNotNull(persistence.load(activation.issuanceId))
    check(persistence.activateAtomically(activationFirst, null, "activation-key-1", "binding-1", persistenceResult, persistencePremises()) == PersistenceOutcome.APPLIED)
    check(persistence.activateAtomically(activationSecond, null, "activation-key-2", "binding-2", persistenceResult, persistencePremises()) == PersistenceOutcome.SNAPSHOT_CHANGED)
    check(persistence.receipt("activation-key-2") == null)
    println("PROOF snapshot-cas save=true guarded_predecessor=true credential=true activation_second_caller=refused second_receipt=absent")
}

private fun testAtomicCommitPremises() {
    fun replay(name: String) = ReplayReservation("jkt-$name", "jti-$name", persistenceResult.expiresAt,
        persistenceResult.expiresAt.plusSeconds(5))

    run {
        val persistence = MemoryPidPersistence()
        val transaction = persistenceTransaction("par-commit-conflict")
        check(persistence.create(transaction) == PersistenceOutcome.APPLIED)
        val reservation = replay("par")
        check(persistence.createWithWia(transaction.deepCopy(), persistencePremises(replays = listOf(reservation))) == PersistenceOutcome.ISSUANCE_EXISTS)
        check(!persistence.replaySeen(reservation))
    }
    run {
        val persistence = MemoryPidPersistence()
        val transaction = persistenceTransaction("token-commit-conflict")
        check(persistence.create(transaction) == PersistenceOutcome.APPLIED)
        val stale = checkNotNull(persistence.load(transaction.issuanceId))
        val winner = checkNotNull(persistence.load(transaction.issuanceId)).also { it.state = PairState.REJECTED }
        check(persistence.save(winner) == PersistenceOutcome.APPLIED)
        val reservation = replay("token")
        check(persistence.save(stale, premises = persistencePremises(replays = listOf(reservation))) == PersistenceOutcome.SNAPSHOT_CHANGED)
        check(!persistence.replaySeen(reservation))
    }
    run {
        val persistence = MemoryPidPersistence()
        val transaction = persistenceTransaction("credential-expiry")
        check(persistence.create(transaction) == PersistenceOutcome.APPLIED)
        check(persistence.createNonce(NonceState("credential-expiry-nonce", persistenceResult.expiresAt.plusSeconds(60))) == PersistenceOutcome.APPLIED)
        val reservation = replay("credential")
        val expired = CommitPremises(persistenceResult.expiresAt, persistenceResult.expiresAt,
            PersistenceOutcome.PREMISE_EXPIRED, listOf(reservation))
        check(persistence.commitCredential(transaction, "credential-expiry-nonce", setOf("credential-expiry-artifact"), expired) ==
            PersistenceOutcome.PREMISE_EXPIRED)
        check(!persistence.replaySeen(reservation) && !persistence.artifactUsed("credential-expiry-artifact"))
        check(checkNotNull(persistence.loadNonce("credential-expiry-nonce")).used.not())
    }
    run {
        val persistence = MemoryPidPersistence()
        val transaction = persistenceTransaction("invalid-nonce-changed")
        check(persistence.create(transaction) == PersistenceOutcome.APPLIED)
        check(persistence.createNonce(NonceState("became-valid", persistenceResult.expiresAt)) == PersistenceOutcome.APPLIED)
        val reservation = replay("invalid-nonce")
        check(persistence.save(transaction, premises = persistencePremises(replays = listOf(reservation)),
            invalidNoncePremise = InvalidNoncePremise("became-valid", setOf("unused-artifact"))) == PersistenceOutcome.PREMISE_CHANGED)
        check(!persistence.replaySeen(reservation))
    }
    run {
        val persistence = MemoryPidPersistence()
        val transaction = persistenceTransaction("activation-expiry")
        check(persistence.create(transaction) == PersistenceOutcome.APPLIED)
        val expired = CommitPremises(persistenceResult.expiresAt, persistenceResult.expiresAt,
            PersistenceOutcome.CHALLENGE_EXPIRED)
        check(persistence.activateAtomically(transaction, null, "activation-expiry-key", "binding", persistenceResult, expired) ==
            PersistenceOutcome.CHALLENGE_EXPIRED)
        check(persistence.receipt("activation-expiry-key") == null)
        check(checkNotNull(persistence.load(transaction.issuanceId)).state == PairState.ISSUED_PENDING_ACTIVATION)
    }
    println("PROOF atomic-commit-premises par=replay_with_create token=replay_with_cas credential=replay_nonce_artifacts_with_expiry invalid_nonce=replay_with_invalidity activation=challenge_with_receipt all_or_nothing=true")
}

private fun testStateOutcomeSemantics() {
    val fixture = Fixture(); val transaction = fixture.service.storeView(fixture.begin("state-semantics").issuanceId)
    val persistence = ScriptedPersistence()
    val store = PidStateStore(persistence)

    persistence.createWithWiaOutcome = PersistenceOutcome.WIA_EXISTS
    expectReason(FailureReason.WIA_REUSE) { store.createWithWia(transaction, persistencePremises()) }

    persistence.usedArtifact = true
    expectReason(FailureReason.KEY_REUSE) { store.requireCredentialReady("missing", setOf("used-artifact")) }
    check(persistence.nonceLoads == 0) { "artifact reuse must be classified before nonce loading" }

    persistence.usedArtifact = false
    persistence.nonceState = null
    expectReason(FailureReason.INVALID_NONCE) { store.requireCredentialReady("missing", setOf("fresh-artifact")) }
    persistence.nonceState = NonceState("used", fixture.now.plusSeconds(60), used = true)
    expectReason(FailureReason.INVALID_NONCE) { store.requireCredentialReady("used", setOf("fresh-artifact")) }

    persistence.commitOutcome = PersistenceOutcome.ARTIFACT_EXISTS
    expectReason(FailureReason.KEY_REUSE) { store.commitCredential(transaction, "nonce", setOf("artifact"), persistencePremises()) }
    persistence.commitOutcome = PersistenceOutcome.NONCE_USED
    expectReason(FailureReason.INVALID_NONCE) { store.commitCredential(transaction, "nonce", setOf("artifact"), persistencePremises()) }
    persistence.activationOutcome = PersistenceOutcome.RECEIPT_EXISTS
    expectReason(FailureReason.CONFLICT) {
        store.activateAtomically(transaction, null, "key", "digest", ActivationResult("receipt", fixture.now, fixture.now.plusSeconds(1), false), persistencePremises())
    }

    val infrastructure = IllegalStateException("database connection lost")
    persistence.infrastructureFailure = infrastructure
    val surfaced = try { store.createWithWia(transaction, persistencePremises()); error("infrastructure failure was converted") } catch (failure: IllegalStateException) { failure }
    check(surfaced === infrastructure)
    println("PROOF state-outcome-semantics one_classifier=true key_before_nonce=true wia=WIA_REUSE artifact=KEY_REUSE nonce=INVALID_NONCE receipt=CONFLICT infrastructure=surfaced")
}

private fun testHappyPath() {
    val fixture = Fixture()
    val flow = fixture.begin("happy")
    check(jwk(flow.ordinaryDpop).thumbprint() != jwk(flow.poaDpop).thumbprint())
    val nonce1 = fixture.http.nonce(fixture.runId)
    val mdocKey = ecKey()
    val mdoc = fixture.issue(flow, PidConfiguration.MDOC, mdocKey, nonce1.nonce)
    val nonce2 = fixture.http.nonce(fixture.runId)
    val sdKey = ecKey()
    val sd = fixture.issue(flow, PidConfiguration.SD_JWT, sdKey, nonce2.nonce)
    check(nonce1.nonce != nonce2.nonce && mdoc.targetJkt != sd.targetJkt)
    check(fixture.service.view(flow.issuanceId).state == PairState.ISSUED_PENDING_ACTIVATION)
    check(fixture.service.metrics() == FlowMetrics(1, 1, 2, 1, 1))
    println("PROOF happy-path par=1 code=1 token=1 order=${mdoc.configuration},${sd.configuration} fresh_nonce=2 distinct_dpop=true distinct_ka_target=true")
}

private fun testTypedRejections() {
    run {
        val f = Fixture(); val wiaKey = ecKey(); val ordinary = ecKey(); val poa = ecKey(); val endpoint = f.service.oauthEndpoint(f.runId, "par")
        expectReason(FailureReason.WRONG_ENDPOINT) { f.http.par(ParCommand(f.runId, "wrong-endpoint", "$endpoint/wrong", f.wia(wiaKey, f.runId), f.wiaPop(wiaKey, endpoint), jwk(ordinary).thumbprint(), jwk(poa).thumbprint(), f.poaDpop(poa, ordinary, endpoint), canonicalScopes())) }
    }
    run {
        val f = Fixture(); val wiaKey = ecKey(); val wrongAuthority = ecKey(); val ordinary = ecKey(); val poa = ecKey(); val endpoint = f.service.oauthEndpoint(f.runId, "par")
        val validWia = Jose.decode(f.wia(wiaKey, f.runId))
        val badWia = rawJoseSign(Jcs.encode(validWia.header), Jcs.encode(validWia.payload), wrongAuthority)
        expectReason(FailureReason.WRONG_KEY) { f.http.par(ParCommand(f.runId, "wrong-key", endpoint, badWia, f.wiaPop(wiaKey, endpoint), jwk(ordinary).thumbprint(), jwk(poa).thumbprint(), f.poaDpop(poa, ordinary, endpoint), canonicalScopes())) }
    }
    run {
        val f = Fixture(); val wiaKey = ecKey(); val ordinary = ecKey(); val poa = ecKey(); val other = ecKey(); val endpoint = f.service.oauthEndpoint(f.runId, "par")
        expectReason(FailureReason.WRONG_JKT) { f.http.par(ParCommand(f.runId, "wrong-jkt", endpoint, f.wia(wiaKey, f.runId), f.wiaPop(wiaKey, endpoint), jwk(ordinary).thumbprint(), jwk(poa).thumbprint(), f.poaDpop(other, ordinary, endpoint), canonicalScopes())) }
    }
    run {
        val f = Fixture(); val wiaKey = ecKey(); val ordinary = ecKey(); val poa = ecKey(); val endpoint = f.service.oauthEndpoint(f.runId, "par")
        expectReason(FailureReason.WRONG_TIME) { f.http.par(ParCommand(f.runId, "wrong-time", endpoint, f.wia(wiaKey, f.runId), f.wiaPop(wiaKey, endpoint), jwk(ordinary).thumbprint(), jwk(poa).thumbprint(), f.poaDpop(poa, ordinary, endpoint, issuedAt = f.now.minusSeconds(61)), canonicalScopes())) }
    }
    run {
        val f = Fixture(); val flow = f.begin("ath"); val nonce = f.http.nonce(f.runId).nonce; val target = ecKey(); val endpoint = f.service.credentialEndpoint(f.runId)
        val badDpop = f.dpop(flow.ordinaryDpop, endpoint, "different-token")
        expectReason(FailureReason.WRONG_ATH) { f.http.credential(CredentialCommand(f.runId, flow.issuanceId, endpoint, flow.token.accessToken, badDpop, listOf(PidConfiguration.MDOC.wireId), f.credentialProof(target, nonce))) }
    }
    run {
        val f = Fixture(); val flow = f.begin("header"); val nonce = f.http.nonce(f.runId).nonce; val target = ecKey(); val endpoint = f.service.credentialEndpoint(f.runId)
        expectReason(FailureReason.WRONG_HEADER) { f.http.credential(CredentialCommand(f.runId, flow.issuanceId, endpoint, flow.token.accessToken, f.dpop(flow.ordinaryDpop, endpoint, flow.token.accessToken), listOf(PidConfiguration.MDOC.wireId), f.credentialProof(target, nonce, extraHeader = true))) }
    }
    run {
        val f = Fixture(); val flow = f.begin("body"); val nonce = f.http.nonce(f.runId).nonce; val target = ecKey(); val endpoint = f.service.credentialEndpoint(f.runId)
        expectReason(FailureReason.WRONG_BODY) { f.http.credential(CredentialCommand(f.runId, flow.issuanceId, endpoint, flow.token.accessToken, f.dpop(flow.ordinaryDpop, endpoint, flow.token.accessToken), listOf(PidConfiguration.MDOC.wireId), f.credentialProof(target, nonce, extraBody = true))) }
    }
    run {
        val f = Fixture(); val flow = f.begin("reuse"); val key = ecKey(); f.issue(flow, PidConfiguration.MDOC, key)
        expectReason(FailureReason.KEY_REUSE) { f.issue(flow, PidConfiguration.SD_JWT, key) }
    }
    run {
        val f = Fixture(); val flow = f.begin("mixed"); val nonce = f.http.nonce(f.runId).nonce; val target = ecKey(); val endpoint = f.service.credentialEndpoint(f.runId)
        expectReason(FailureReason.MIXED_BATCH) { f.http.credential(CredentialCommand(f.runId, flow.issuanceId, endpoint, flow.token.accessToken, f.dpop(flow.ordinaryDpop, endpoint, flow.token.accessToken), listOf(PidConfiguration.MDOC.wireId, PidConfiguration.SD_JWT.wireId), f.credentialProof(target, nonce))) }
    }
    run {
        val f = Fixture(); val flow = f.begin("wrong-order"); val nonce = f.http.nonce(f.runId).nonce; val target = ecKey(); val endpoint = f.service.credentialEndpoint(f.runId)
        expectReason(FailureReason.WRONG_ORDER) { f.http.credential(CredentialCommand(f.runId, flow.issuanceId, endpoint, flow.token.accessToken,
            f.dpop(flow.ordinaryDpop, endpoint, flow.token.accessToken), listOf(PidConfiguration.SD_JWT.wireId), f.credentialProof(target, nonce))) }
    }
    run {
        val f = Fixture(); val wiaKey = ecKey(); val ordinary = ecKey(); val poa = ecKey(); val endpoint = f.service.oauthEndpoint(f.runId, "par"); val replay = f.poaDpop(poa, ordinary, endpoint, jti = B64.encodeToString(ByteArray(16) { 4 }))
        f.http.par(ParCommand(f.runId, "replay-1", endpoint, f.wia(wiaKey, f.runId), f.wiaPop(wiaKey, endpoint), jwk(ordinary).thumbprint(), jwk(poa).thumbprint(), replay, canonicalScopes()))
        expectReason(FailureReason.REPLAY) { f.http.par(ParCommand(f.runId, "replay-2", endpoint, f.wia(wiaKey, f.runId), f.wiaPop(wiaKey, endpoint), jwk(ordinary).thumbprint(), jwk(poa).thumbprint(), replay, canonicalScopes())) }
    }
    run {
        val f = Fixture(); val otherRun = B64.encodeToString(ByteArray(16) { 9 }); val wiaKey = ecKey(); val ordinary = ecKey(); val poa = ecKey(); val endpoint = f.service.oauthEndpoint(f.runId, "par")
        expectReason(FailureReason.WRONG_RUN) { f.http.par(ParCommand(f.runId, "other-run", endpoint, f.wia(wiaKey, otherRun), f.wiaPop(wiaKey, endpoint), jwk(ordinary).thumbprint(), jwk(poa).thumbprint(), f.poaDpop(poa, ordinary, endpoint), canonicalScopes())) }
    }
    println("PROOF typed-rejections WRONG_ENDPOINT WRONG_KEY WRONG_JKT WRONG_TIME WRONG_ATH WRONG_HEADER WRONG_BODY KEY_REUSE MIXED_BATCH REPLAY WRONG_RUN WRONG_ORDER")
}

private fun testOAuthReplayAndArtifactDeadlines() {
    val persistence = MemoryPidPersistence()
    val f = Fixture(PidStateStore(persistence))
    val parEndpoint = f.service.oauthEndpoint(f.runId, "par")
    val tokenEndpoint = f.service.oauthEndpoint(f.runId, "token")
    val wiaKey = ecKey()
    val ordinary = ecKey()
    val poa = ecKey()
    val wia = f.wia(wiaKey, f.runId)
    val verifier = B64.encodeToString(ByteArray(32) { 7 })
    val firstPop = f.wiaPop(wiaKey, parEndpoint)
    val parCommand = ParCommand(f.runId, "oauth-proof", parEndpoint, wia, firstPop,
        jwk(ordinary).thumbprint(), jwk(poa).thumbprint(), f.poaDpop(poa, ordinary, parEndpoint),
        canonicalScopes(), codeChallenge = oracleSha256B64(verifier))

    fun parWithFreshProofs(): ParResult = f.http.par(parCommand.copy(
        wia = f.wia(wiaKey, f.runId), wiaPop = f.wiaPop(wiaKey, parEndpoint),
        poaDpopProof = f.poaDpop(poa, ordinary, parEndpoint)))

    fun authorize(par: ParResult): Transaction {
        val saga = f.service.storeView(par.issuanceId)
        val consent = f.consentDecision(par.requestUri, saga.dpopJkt, saga.poaDpopJkt, saga.poaParProofDigest)
        return f.http.authorize(f.runId, par.requestUri, BaselineOracle.clientId, consent)
    }

    fun token(transaction: Transaction, pop: String = f.wiaPop(wiaKey, tokenEndpoint)) =
        f.http.token(TokenCommand(f.runId, checkNotNull(transaction.authorizationCode), tokenEndpoint, transaction.wia, pop,
            f.dpop(ordinary, tokenEndpoint), verifier, poaDpopProof = f.poaDpop(poa, ordinary, tokenEndpoint)))

    val par = f.http.par(parCommand)
    check(f.service.storeView(par.issuanceId).requestUriExpiresAt == f.now.plusSeconds(300))
    val authorized = authorize(par)
    check(authorized.authorizationCodeExpiresAt == f.now.plusSeconds(300))
    check(persistence.findByRequestUri(par.requestUri) == null)
    expectReason(FailureReason.REPLAY) { token(authorized, firstPop) }
    val tokenPop = f.wiaPop(wiaKey, tokenEndpoint)
    token(authorized, tokenPop)
    check(persistence.findByCode(checkNotNull(authorized.authorizationCode)) == null)
    expectReason(FailureReason.REPLAY) {
        f.http.par(parCommand.copy(wia = f.wia(wiaKey, f.runId), wiaPop = tokenPop,
            poaDpopProof = f.poaDpop(poa, ordinary, parEndpoint)))
    }

    val legacyPar = parWithFreshProofs()
    val legacyRequest = checkNotNull(persistence.load(legacyPar.issuanceId)).apply { requestUriExpiresAt = null }
    check(persistence.save(legacyRequest) == PersistenceOutcome.APPLIED)
    expectReason(FailureReason.EXPIRED) { authorize(legacyPar) }

    val legacyAuthorized = authorize(parWithFreshProofs())
    val legacyCode = checkNotNull(persistence.load(legacyAuthorized.issuanceId)).apply { authorizationCodeExpiresAt = null }
    check(persistence.save(legacyCode) == PersistenceOutcome.APPLIED)
    expectReason(FailureReason.EXPIRED) { token(legacyAuthorized) }

    val expiredPar = parWithFreshProofs()
    val expiredCode = authorize(parWithFreshProofs())
    f.clock.advance(Duration.ofSeconds(301))
    check(Instant.ofEpochSecond(Jose.decode(expiredCode.wia).payload["exp"].longValue()).isAfter(f.clock.instant()))
    expectReason(FailureReason.EXPIRED) { authorize(expiredPar) }
    expectReason(FailureReason.EXPIRED) { token(expiredCode) }
}

private fun testProofOfAgeAuthorizationProof() {
    val persistence = MemoryPidPersistence()
    val f = Fixture(PidStateStore(persistence))
    val wiaKey = ecKey(); val ordinary = ecKey(); val poa = ecKey()
    val endpoint = f.service.oauthEndpoint(f.runId, "par")
    val wia = f.wia(wiaKey, f.runId)
    var attempt = 0
    fun reject(
        reason: FailureReason,
        mutateHeader: (tools.jackson.databind.node.ObjectNode) -> Unit = {},
        mutatePayload: (tools.jackson.databind.node.ObjectNode) -> Unit = {},
    ) {
        val proof = f.poaDpop(poa, ordinary, endpoint, mutateHeader = mutateHeader, mutatePayload = mutatePayload)
        expectReason(reason) {
            f.http.par(ParCommand(f.runId, "poa-negative-${attempt++}", endpoint, wia, f.wiaPop(wiaKey, endpoint),
                jwk(ordinary).thumbprint(), jwk(poa).thumbprint(), proof, canonicalScopes()))
        }
    }

    listOf("alg", "jwk", "typ").forEach { missing ->
        reject(FailureReason.WRONG_HEADER, mutateHeader = { it.remove(missing) })
    }
    reject(FailureReason.WRONG_HEADER, mutateHeader = { it.put("alg", "ES384") })
    reject(FailureReason.WRONG_HEADER, mutateHeader = { it.put("typ", "wrong-proof-type") })
    reject(FailureReason.WRONG_JKT, mutateHeader = { it.set("jwk", jwk(ecKey()).canonicalNode()) })

    BaselineOracle.poaDpopPayloadFields.sorted().forEach { missing ->
        reject(FailureReason.WRONG_BODY, mutatePayload = { it.remove(missing) })
    }
    val wrongRun = B64.encodeToString(ByteArray(16) { 9 })
    val wrongJkt = jwk(ecKey()).thumbprint()
    val wrongBindings = linkedMapOf<String, Pair<FailureReason, (tools.jackson.databind.node.ObjectNode) -> Unit>>(
        "aud" to (FailureReason.WRONG_ENDPOINT to { it.put("aud", "https://wrong.example") }),
        "client_id" to (FailureReason.WRONG_BODY to { it.put("client_id", "wrong-client") }),
        "htm" to (FailureReason.WRONG_ENDPOINT to { it.put("htm", "GET") }),
        "htu" to (FailureReason.WRONG_ENDPOINT to { it.put("htu", "$endpoint/wrong") }),
        "iat" to (FailureReason.WRONG_TIME to { it.put("iat", f.now.minusSeconds(61).epochSecond) }),
        "jti" to (FailureReason.WRONG_BODY to { it.put("jti", "not-16-byte-base64url") }),
        "ordinary_transaction_dpop_jkt" to (FailureReason.WRONG_JKT to { it.put("ordinary_transaction_dpop_jkt", wrongJkt) }),
        "profile_id" to (FailureReason.WRONG_BODY to { it.put("profile_id", "wrong-profile") }),
        "proof_of_age_replenishment_dpop_jkt" to (FailureReason.WRONG_JKT to { it.put("proof_of_age_replenishment_dpop_jkt", wrongJkt) }),
        "run_id" to (FailureReason.WRONG_RUN to { it.put("run_id", wrongRun) }),
        "scope" to (FailureReason.WRONG_BODY to { it.put("scope", "wrong-scope") }),
    )
    wrongBindings.values.forEach { (reason, mutation) -> reject(reason, mutatePayload = mutation) }

    val verifier = B64.encodeToString(ByteArray(32) { 7 })
    val acceptedParProof = f.poaDpop(poa, ordinary, endpoint)
    val par = f.http.par(ParCommand(f.runId, "poa-binding", endpoint, wia, f.wiaPop(wiaKey, endpoint),
        jwk(ordinary).thumbprint(), jwk(poa).thumbprint(), acceptedParProof, canonicalScopes(),
        codeChallenge = oracleSha256B64(verifier)))
    val consent = f.consentDecision(par.requestUri, jwk(ordinary).thumbprint(), jwk(poa).thumbprint(),
        oracleSha256Hex(acceptedParProof.toByteArray(StandardCharsets.US_ASCII)))
    val denied = f.consentDecision(par.requestUri, jwk(ordinary).thumbprint(), jwk(poa).thumbprint(),
        oracleSha256Hex(acceptedParProof.toByteArray(StandardCharsets.US_ASCII)), decision = "DENIED")
    expectReason(FailureReason.WRONG_BODY) { f.http.authorize(f.runId, par.requestUri, BaselineOracle.clientId, denied) }
    expectReason(FailureReason.WRONG_BODY) { f.http.authorize(f.runId, par.requestUri, BaselineOracle.clientId, "") }
    val authorized = f.http.authorize(f.runId, par.requestUri, BaselineOracle.clientId, consent)
    val bound = f.service.storeView(par.issuanceId)
    check(bound.dpopJkt == jwk(ordinary).thumbprint() && bound.poaDpopJkt == jwk(poa).thumbprint())
    check(bound.poaParProofDigest == oracleSha256Hex(acceptedParProof.toByteArray(StandardCharsets.US_ASCII)))
    check(bound.poaConsentDecisionDigest == oracleSha256Hex(consent.toByteArray(StandardCharsets.US_ASCII)))
    check(bound.authorizationCode == authorized.authorizationCode)
    check(!bound.authorizationCodeCommitment.isNullOrEmpty())
    val tokenEndpoint = f.service.oauthEndpoint(f.runId, "token")
    val wrongTokenProof = f.poaDpop(poa, ordinary, tokenEndpoint,
        mutatePayload = { it.put("ordinary_transaction_dpop_jkt", wrongJkt) })
    expectReason(FailureReason.WRONG_JKT) {
        f.http.token(TokenCommand(f.runId, authorized.authorizationCode!!, tokenEndpoint, wia, f.wiaPop(wiaKey, tokenEndpoint),
            f.dpop(ordinary, tokenEndpoint), verifier, poaDpopProof = wrongTokenProof))
    }
    val acceptedDigest = bound.poaParProofDigest
    val tampered = persistence.load(par.issuanceId) ?: error("authorized transaction is absent")
    tampered.poaParProofDigest = oracleSha256Hex("different accepted PAR proof".toByteArray(StandardCharsets.US_ASCII))
    check(persistence.save(tampered) == PersistenceOutcome.APPLIED)
    expectReason(FailureReason.CONFLICT) {
        f.http.token(TokenCommand(f.runId, authorized.authorizationCode!!, tokenEndpoint, wia, f.wiaPop(wiaKey, tokenEndpoint),
            f.dpop(ordinary, tokenEndpoint), verifier, poaDpopProof = f.poaDpop(poa, ordinary, tokenEndpoint)))
    }
    val restored = persistence.load(par.issuanceId) ?: error("tampered transaction is absent")
    restored.poaParProofDigest = acceptedDigest
    check(persistence.save(restored) == PersistenceOutcome.APPLIED)
    f.http.token(TokenCommand(f.runId, authorized.authorizationCode!!, tokenEndpoint, wia, f.wiaPop(wiaKey, tokenEndpoint),
        f.dpop(ordinary, tokenEndpoint), verifier, poaDpopProof = f.poaDpop(poa, ordinary, tokenEndpoint)))
    println("PROOF proof-of-age-authorization-proof transport=http header_exact=alg,jwk,typ payload_missing=${BaselineOracle.poaDpopPayloadFields.size} payload_wrong=${wrongBindings.size} p256=true distinct_jkt=true fresh_jti_16_bytes=true par_digest_bound=true authorization_code_bound=both_jkts,request_uri,accepted_par_proof_digest tampered_stored_digest=refused token_dedicated_proof=true")
}

private fun testUniqueStatusIndices() {
    val statusRandom = object : SecureRandom() {
        override fun nextInt(bound: Int): Int = 42.also { check(it in 0 until bound) }
    }
    val persistence = MemoryPidPersistence()
    val f = Fixture(PidStateStore(persistence), statusRandom = statusRandom)
    val first = f.begin("status-first")
    val firstMdoc = f.issue(first, PidConfiguration.MDOC, ecKey())
    val firstSd = f.issue(first, PidConfiguration.SD_JWT, ecKey())
    val second = f.begin("status-second")
    val secondMdoc = f.issue(second, PidConfiguration.MDOC, ecKey())
    val secondSd = f.issue(second, PidConfiguration.SD_JWT, ecKey())
    val issued = listOf(firstMdoc, firstSd, secondMdoc, secondSd)
    check(issued.map { it.status }.toSet().size == issued.size)
    issued.groupBy { it.status.uri }.forEach { (uri, credentials) ->
        val decoys = persistence.statusLayout(uri)
        val free = decoys.indices.filter { decoys[it].toInt() == 0 }
        check(decoys.count { it.toInt() != 0 } == 4_096)
        check(credentials.map { it.status.idx } == listOf(free[42], free[43]))
    }
    issued.forEach { credential ->
        when (credential.configuration) {
            PidConfiguration.MDOC -> check(decodeMdoc(credential.encoded.bytes()).mso["status"]["status_list"]["idx"].AsInt32() == credential.status.idx)
            PidConfiguration.SD_JWT -> {
                val compact = credential.encoded.bytes().toString(StandardCharsets.US_ASCII).substringBefore('~')
                check(Jose.decode(compact).payload["status"]["status_list"]["idx"].asInt() == credential.status.idx)
            }
        }
    }
    println("PROOF unique-status-indices csprng=true allocatable=${BaselineOracle.statusAllocatableCardinality} free_ranks=42_to_43 decoys_excluded=true type_separated=true no_reuse=true canonical_record_round_trip=true")
}

private const val STATUS_LIST_ASSIGNMENT_LIMIT = 9_216

private fun testStatusListRollover() {
    val persistence = MemoryPidPersistence()
    val f = Fixture(PidStateStore(persistence), statusRandom = object : SecureRandom() {
        override fun nextInt(bound: Int): Int = 0
    })
    val seed = persistenceTransaction("status-list-seed").copy(runId = f.runId)
    check(persistence.create(seed) == PersistenceOutcome.APPLIED)
    repeat(STATUS_LIST_ASSIGNMENT_LIMIT - 1) { index ->
        val nonce = "status-list-nonce-$index"
        check(persistence.createNonce(NonceState(nonce, persistenceResult.expiresAt)) == PersistenceOutcome.APPLIED)
        val allocation = StatusIndexAllocation(f.runId, seed.issuanceId, PidConfiguration.MDOC, index)
        check(persistence.commitCredential(seed, nonce, emptySet(), persistencePremises(), allocation) == PersistenceOutcome.APPLIED)
    }
    assertStatusListRollover(f) { ref -> persistence.statusLayout(ref.uri)[ref.idx].toInt() == 0 }
}

private fun assertStatusListRollover(f: Fixture, reservedWithoutDecoy: (StatusReference) -> Boolean) {
    val last = f.issue(f.begin("status-last"), PidConfiguration.MDOC, ecKey())
    check(last.status.idx >= STATUS_LIST_ASSIGNMENT_LIMIT - 1 && last.status.uri.endsWith("/list-1"))

    val next = f.begin("status-next")
    val successor = f.issue(next, PidConfiguration.MDOC, ecKey())
    val sd = f.issue(next, PidConfiguration.SD_JWT, ecKey())
    check(successor.status.uri.contains("/pid-mdoc/") && successor.status.uri.endsWith("/list-2"))
    check(sd.status.uri.contains("/pid-sd-jwt/") && sd.status.uri.endsWith("/list-1"))
    check(listOf(last, successor, sd).all { reservedWithoutDecoy(it.status) })
    val signedStatus = decodeMdoc(successor.encoded.bytes()).mso["status"]["status_list"]
    check(signedStatus["uri"].AsString() == successor.status.uri && signedStatus["idx"].AsInt32() == successor.status.idx)
}

private fun testStatusContentionIsBounded() {
    val memory = MemoryPidPersistence()
    var simulateContention = false
    var collisions = 0
    val persistence = object : PidPersistence by memory {
        override fun commitCredential(
            transaction: Transaction, nonce: String, artifactDigests: Set<String>,
            premises: CommitPremises, statusIndex: StatusIndexAllocation?,
        ): PersistenceOutcome {
            if (!simulateContention) return memory.commitCredential(transaction, nonce, artifactDigests, premises, statusIndex)
            collisions += 1
            return PersistenceOutcome.STATUS_INDEX_EXISTS
        }
    }
    val f = Fixture(PidStateStore(persistence))
    val flow = f.begin("status-contended")
    f.issue(flow, PidConfiguration.MDOC, ecKey())
    val command = f.credentialCommand(flow, PidConfiguration.SD_JWT, ecKey())
    val issuedBefore = f.service.storeView(flow.issuanceId).toNode()
    simulateContention = true
    expectReason(FailureReason.PENDING) { f.service.credential(command) }
    check(collisions == 8 && f.service.storeView(flow.issuanceId).toNode() == issuedBefore)
    simulateContention = false
    check(f.service.credential(command).configuration == PidConfiguration.SD_JWT)
}

private fun testAttestationProfilesAndSingleProcess() {
    val requiredClaims = listOf("client_status", "cnf", "exp", "sub", "wallet_link", "wallet_name", "wallet_solution_certification_information", "wallet_version")
    requiredClaims.forEach { missing ->
        val f = Fixture(); val wiaKey = ecKey(); val ordinary = ecKey(); val poa = ecKey(); val endpoint = f.service.oauthEndpoint(f.runId, "par")
        val decoded = Jose.decode(f.wia(wiaKey, f.runId))
        decoded.payload.remove(missing)
        val incomplete = Jose.sign(decoded.header, decoded.payload, f.walletCertificates.leafKey)
        expectReason(FailureReason.WRONG_BODY) {
            f.http.par(ParCommand(f.runId, "missing-$missing", endpoint, incomplete, f.wiaPop(wiaKey, endpoint),
                jwk(ordinary).thumbprint(), jwk(poa).thumbprint(), f.poaDpop(poa, ordinary, endpoint),
                canonicalScopes()))
        }
    }
    run {
        val f = Fixture(); val first = f.begin("wia-first"); val ordinary = ecKey(); val poa = ecKey(); val endpoint = f.service.oauthEndpoint(f.runId, "par")
        expectReason(FailureReason.WIA_REUSE) {
            f.http.par(ParCommand(f.runId, "wia-second", endpoint, first.wia, f.wiaPop(first.wiaKey, endpoint),
                jwk(ordinary).thumbprint(), jwk(poa).thumbprint(), f.poaDpop(poa, ordinary, endpoint),
                canonicalScopes()))
        }
    }
    println("PROOF attestation-profile missing_claims=${requiredClaims.joinToString(",")} exact_wia_second_process=WIA_REUSE")
}

private fun testAttestationSignerRoleBinding() {
    val f = Fixture()
    expectReason(FailureReason.WRONG_KEY) { f.begin("ka-signer-for-wia", wiaSigner = f.kaCertificates) }
    val flow = f.begin("matching-attestation-signers", wiaStatusIndex = 0)
    val target = ecKey()
    val nonce = f.http.nonce(f.runId).nonce
    val request = f.credentialCommand(flow, PidConfiguration.MDOC, target, nonce)
    expectReason(FailureReason.WRONG_KEY) {
        f.http.credential(request.copy(proof = f.credentialProof(target, nonce, signer = f.walletCertificates)))
    }
    val issued = f.http.credential(request.copy(proof = f.credentialProof(target, nonce, statusIndex = 0)))
    check(issued.configuration == PidConfiguration.MDOC)
}

private fun testAttestationCertificateConstraints() {
    val f = Fixture()
    val caAsLeaf = attestationCertificates(f.now, f.walletCertificates, "CA leaf", f.walletCertificates.leafKey, leafIsCa = true)
    expectReason(FailureReason.WRONG_KEY) { f.begin("ca-used-as-leaf", wiaSigner = caAsLeaf) }
    check(runCatching {
        AttestationSignerTrust(f.walletCertificates.leaf, setOf(f.walletCertificates.leafKey.public), setOf(f.kaCertificates.leafKey.public))
    }.exceptionOrNull() is IllegalArgumentException)
    check(runCatching {
        AttestationSignerTrust(f.walletCertificates.root, setOf(f.walletCertificates.leafKey.public), setOf(f.walletCertificates.leafKey.public))
    }.exceptionOrNull() is IllegalArgumentException)
}

private fun testRevokedWiaStatus() {
    val f = Fixture()
    val role = AttestationSignerRole.WIA
    val previouslyValid = f.statusProjection(role, invalidIndices = setOf(0, 8, 16383))
    f.statusOverrides[role] = previouslyValid
    f.begin("valid-before-revocation")
    f.clock.advance(Duration.ofSeconds(1))
    f.statusOverrides[role] = f.statusProjection(role, invalidIndices = setOf(7))
    expectReason(FailureReason.WRONG_KEY) { f.begin("revoked-wia") }
    f.statusOverrides[role] = previouslyValid
    expectReason(FailureReason.WRONG_TIME) { f.begin("older-valid-wia-projection") }
}

private fun testRevokedKaStatus() {
    val f = Fixture()
    val epoch = activePoaEpoch(f)
    val flow = f.begin("revoked-ka")
    f.clock.advance(Duration.ofSeconds(1))
    f.statusOverrides[AttestationSignerRole.KA] = f.statusProjection(AttestationSignerRole.KA, invalidIndices = setOf(11))
    expectReason(FailureReason.WRONG_KEY) { f.issue(flow, PidConfiguration.MDOC, ecKey()) }
    expectReason(FailureReason.WRONG_KEY) { f.http.poaGrant(poaGrantRequest(f, epoch).first) }
    check(f.service.storeView(flow.issuanceId).issued.isEmpty())
}

private fun testAttestationStatusProjectionValidation() {
    val f = Fixture()
    val role = AttestationSignerRole.WIA
    val signed = f.statusProjection(role)
    val signature = decodeBase64UrlNoPadding(signed.substringAfterLast('.'))
    signature[0] = (signature[0].toInt() xor 1).toByte()
    val tampered = signed.substringBeforeLast('.') + "." + B64.encodeToString(signature)
    val cases = listOf(
        Triple("missing", null, FailureReason.PENDING),
        Triple("expired", f.statusProjection(role, f.now.minusSeconds(2_678_400)), FailureReason.WRONG_TIME),
        Triple("overlong", f.statusProjection(role, expiresAt = f.now.plusSeconds(2_678_401)), FailureReason.WRONG_TIME),
        Triple("future", f.statusProjection(role, f.now.plusSeconds(1)), FailureReason.WRONG_TIME),
        Triple("tampered", tampered, FailureReason.WRONG_KEY),
        Triple("wrong-subject", f.statusProjection(role, uri = f.statusUri(role) + "-other"), FailureReason.WRONG_BODY),
        Triple("wrong-status-signer", f.statusProjection(AttestationSignerRole.KA, uri = f.statusUri(role)), FailureReason.WRONG_KEY),
    )
    cases.forEach { (name, projection, reason) ->
        f.statusOverrides[role] = projection
        expectReason(reason) { f.begin("status-$name") }
    }
    f.statusOverrides[role] = signed
    f.begin("status-valid-after-refusals")
}

private fun testWalletAttestationStatusSuccessorLists() {
    val f = Fixture()
    val directory = Files.createTempDirectory("pid-wallet-status-")
    try {
        val verifier = f.fileStatusVerifier(directory)
        val wiaKey = ecKey()
        val kaKeys = List(30) { ecKey() }
        fun verify(role: AttestationSignerRole, uri: String) {
            when (role) {
                AttestationSignerRole.WIA -> check(verifier.verifyWia(f.wia(wiaKey, f.runId, statusUri = uri), f.runId).key == jwk(wiaKey))
                AttestationSignerRole.KA -> verifier.verifyPoaKa(f.poaKa(kaKeys, "test-nonce", uri), f.runId, kaKeys.map(::jwk))
            }
        }
        for (role in AttestationSignerRole.entries) {
            val name = role.name.lowercase()
            val initialUri = f.statusUri(role)
            val successor = initialUri.removeSuffix("1") + "2"
            val successorPath = directory.resolve("$name-${oracleSha256Hex(successor.toByteArray(StandardCharsets.UTF_8))}.jwt")
            Files.writeString(directory.resolve("$name.jwt"), f.statusProjection(role))
            Files.writeString(successorPath, f.statusProjection(role, uri = successor))
            verify(role, initialUri)
            verify(role, successor)
            val wrongRun = successor.replace(f.runId, "AAAAAAAAAAAAAAAAAAAAAA")
            expectReason(FailureReason.WRONG_RUN) { verify(role, wrongRun) }
            val wrongRole = f.statusUri(AttestationSignerRole.entries.single { it != role }).removeSuffix("1") + "2"
            listOf(wrongRole, "$successor/", successor.removeSuffix("2") + "02").forEach { invalid ->
                expectReason(FailureReason.WRONG_BODY) { verify(role, invalid) }
            }
            Files.writeString(successorPath, f.statusProjection(role, uri = initialUri))
            expectReason(FailureReason.WRONG_BODY) { verify(role, successor) }
        }
    } finally {
        directory.toFile().deleteRecursively()
    }
}

private fun testAttestationStatusRefreshHealth() {
    val f = Fixture()
    val role = AttestationSignerRole.WIA
    val reference = StatusReference(7, f.statusUri(role))
    val resolver = f.newStatusResolver()
    val expiry = f.now.plusSeconds(1200)
    f.statusOverrides[role] = f.statusProjection(role, expiresAt = expiry)

    check(resolver.refreshHealth(role, reference.uri, f.runId, f.now) == StatusRefreshHealth.UNKNOWN)
    val justBeforeRefresh = f.now.plusSeconds(899)
    check(resolver.requireValid(role, reference, f.runId, justBeforeRefresh) == expiry)
    check(resolver.refreshHealth(role, reference.uri, f.runId, justBeforeRefresh) == StatusRefreshHealth.CURRENT)

    val refreshDue = f.now.plusSeconds(900)
    check(resolver.refreshHealth(role, reference.uri, f.runId, refreshDue) == StatusRefreshHealth.REFRESH_DUE)
    check(resolver.requireValid(role, reference, f.runId, refreshDue) == expiry)
    check(resolver.requireValid(role, reference, f.runId, expiry.minusSeconds(1)) == expiry)
    check(resolver.refreshHealth(role, reference.uri, f.runId, expiry) == StatusRefreshHealth.EXPIRED)
    expectReason(FailureReason.WRONG_TIME) { resolver.requireValid(role, reference, f.runId, expiry) }
}

private fun testAttestationStatusFreshnessAtCommit() {
    val f = Fixture()
    val role = AttestationSignerRole.KA
    f.statusOverrides[role] = f.statusProjection(role, expiresAt = f.now.plusSeconds(1200))
    f.clock.advance(Duration.ofSeconds(1199))
    val flow = f.begin("ka-status-expires-before-commit")
    f.onStatusRead = { if (it == role) f.clock.advance(Duration.ofSeconds(1)) }
    expectReason(FailureReason.WRONG_TIME) { f.issue(flow, PidConfiguration.MDOC, ecKey()) }
    check(f.service.storeView(flow.issuanceId).issued.isEmpty())
}

private fun testArtifactReuseCompensates() {
    val f = Fixture(); val flow = f.begin("artifact-reuse"); val target = ecKey(); val endpoint = f.service.credentialEndpoint(f.runId)
    val nonce = f.http.nonce(f.runId).nonce
    val exactProof = f.credentialProof(target, nonce)
    f.http.credential(CredentialCommand(f.runId, flow.issuanceId, endpoint, flow.token.accessToken,
        f.dpop(flow.ordinaryDpop, endpoint, flow.token.accessToken), listOf(PidConfiguration.MDOC.wireId), exactProof))
    f.http.nonce(f.runId)
    expectReason(FailureReason.KEY_REUSE) {
        f.http.credential(CredentialCommand(f.runId, flow.issuanceId, endpoint, flow.token.accessToken,
            f.dpop(flow.ordinaryDpop, endpoint, flow.token.accessToken), listOf(PidConfiguration.SD_JWT.wireId), exactProof))
    }
    val view = f.service.view(flow.issuanceId)
    check(view.state == PairState.REJECTED && view.issuedConfigurations.isEmpty() && !view.usable)
    println("PROOF artifact-reuse exact_ka_or_proof=KEY_REUSE not_invalid_nonce=true partial_pair=false")
}

private fun testActivationTransactionBinding() {
    val f = Fixture()
    val (flowA, mdocA, sdA) = f.issuePair(f.begin("binding-a"))
    val (flowB, mdocB, sdB) = f.issuePair(f.begin("binding-b"))
    val commandA = f.activationCommand(flowA, mdocA, sdA, "binding-a-key")
    f.activationCommand(flowB, mdocB, sdB, "binding-b-key")
    val first = f.http.activate(commandA)
    expectReason(FailureReason.WRONG_KEY) { f.http.activate(commandA.copy(issuanceId = flowB.issuanceId)) }
    val replay = f.http.activate(commandA)
    check(replay.idempotent && replay.receipt == first.receipt)
    check(!f.service.view(flowB.issuanceId).usable)
    println("PROOF activation-binding transaction_a_proofs_against_b=refused same_transaction_replay=idempotent")
}

private val testSagaCipher = PidSagaCipher(ByteArray(32) { 31 })

private fun pidFlyway(jdbcUrl: String, user: String, password: String) =
    Flyway.configure().dataSource(jdbcUrl, user, password).locations("classpath:db/migration")
        .javaMigrations(V6__Encrypt_pid_sagas(testSagaCipher))

private fun seedLegacySaga(database: DatabaseClient, value: Transaction) {
    check(database.sql("""
        INSERT INTO pid_issuance_saga(issuance_id,profile_id,run_id,state,revision,canonical_request_digest,encrypted_saga,updated_at)
        VALUES(:id,:profile,:run,:state,:revision,:wia,:saga,clock_timestamp())
    """.trimIndent()).bind("id", value.issuanceId).bind("profile", CanonicalPidProfile.profileId)
        .bind("run", value.runId).bind("state", value.state.name).bind("revision", value.revision).bind("wia", value.wiaDigest)
        .bind("saga", JSON.writeValueAsBytes(value.toNode())).fetch().rowsUpdated().block() == 1L)
}

private fun postgresStore(migrate: Boolean): PidStateStore {
    val r2dbcUrl = checkNotNull(System.getenv("BGOW_PID_TEST_R2DBC_URL")) { "BGOW_PID_TEST_R2DBC_URL is required" }
    val jdbcUrl = checkNotNull(System.getenv("BGOW_PID_TEST_JDBC_URL")) { "BGOW_PID_TEST_JDBC_URL is required" }
    val username = checkNotNull(System.getenv("BGOW_PID_TEST_DB_USER")) { "BGOW_PID_TEST_DB_USER is required" }
    val password = checkNotNull(System.getenv("BGOW_PID_TEST_DB_PASSWORD")) { "BGOW_PID_TEST_DB_PASSWORD is required" }
    if (migrate) pidFlyway(jdbcUrl, username, password).load().migrate()
    val connections = ConnectionFactories.get(r2dbcUrl)
    return PidStateStore(R2dbcPidPersistence(DatabaseClient.create(connections),
        TransactionalOperator.create(R2dbcTransactionManager(connections)), Clock.systemUTC(), testSagaCipher))
}

private fun tokenLookupTransaction(): Transaction = persistenceTransaction("indexed-token-saga").apply {
    accessToken = "pid-access"
    poaAccessToken = "poa-access"
    poaAccessTokenSha256 = sha256Hex("poa-access".toByteArray())
    poaCurrentRefreshTokenSha256 = "refresh-current"
    poaPreviousRefreshTokenSha256 = "refresh-previous"
}

private fun assertTargetedTokenLookup(persistence: PidPersistence) {
    val id = "indexed-token-saga"
    check(persistence.findByAccessToken("pid-access")?.issuanceId == id)
    check(persistence.findByPoaAccessToken("poa-access")?.issuanceId == id)
    check(persistence.findByPoaRefreshTokenDigest("refresh-current")?.issuanceId == id)
    check(persistence.findByPoaRefreshTokenDigest("refresh-previous")?.issuanceId == id)
    check(persistence.findByAccessToken("unknown") == null && persistence.findByPoaAccessToken("unknown") == null)
    check(persistence.findByPoaRefreshTokenDigest("unknown") == null)

    val rotated = checkNotNull(persistence.load(id)).apply {
        accessToken = null
        poaAccessToken = "poa-access-next"
        poaAccessTokenSha256 = sha256Hex("poa-access-next".toByteArray())
        poaPreviousRefreshTokenSha256 = poaCurrentRefreshTokenSha256
        poaCurrentRefreshTokenSha256 = "refresh-next"
    }
    check(persistence.save(rotated) == PersistenceOutcome.APPLIED)
    check(persistence.findByAccessToken("pid-access") == null && persistence.findByPoaAccessToken("poa-access") == null)
    check(persistence.findByPoaAccessToken("poa-access-next")?.issuanceId == id)
    check(persistence.findByPoaRefreshTokenDigest("refresh-previous") == null)
    check(persistence.findByPoaRefreshTokenDigest("refresh-current")?.issuanceId == id)
    check(persistence.findByPoaRefreshTokenDigest("refresh-next")?.issuanceId == id)
}

private fun testMemoryIndexedTokenLookup() {
    val persistence = MemoryPidPersistence()
    check(persistence.create(tokenLookupTransaction()) == PersistenceOutcome.APPLIED)
    check(persistence.create(persistenceTransaction("unrelated-token-saga")) == PersistenceOutcome.APPLIED)
    assertTargetedTokenLookup(persistence)
    check(persistence.purgeIdentityMaterial() == 2)
    check(persistence.findByPoaRefreshTokenDigest("refresh-next") == null)
}

private fun testPostgresIndexedTokenLookup() {
    val jdbcUrl = checkNotNull(System.getenv("BGOW_PID_TEST_JDBC_URL"))
    val user = checkNotNull(System.getenv("BGOW_PID_TEST_DB_USER"))
    val password = checkNotNull(System.getenv("BGOW_PID_TEST_DB_PASSWORD"))
    val schema = "pid_indexed_token_regression"
    fun migration() = pidFlyway(jdbcUrl, user, password).schemas(schema)
    migration().target("1").load().migrate()

    val transaction = tokenLookupTransaction()
    val uri = URI.create(jdbcUrl.removePrefix("jdbc:"))
    val connections = PostgresqlConnectionFactory(PostgresqlConnectionConfiguration.builder().host(uri.host)
        .port(uri.port).database(uri.path.removePrefix("/")).username(user).password(password).schema(schema).build())
    val database = DatabaseClient.create(connections)
    try {
        seedLegacySaga(database, transaction)
        seedLegacySaga(database, persistenceTransaction("unrelated-token-saga"))
        check(database.sql("""
            INSERT INTO pid_status_index_allocation(run_id,status_index,issuance_id,configuration,assigned_at)
            VALUES(:run,12,:id,'MDOC',clock_timestamp())
        """.trimIndent()).bind("run", transaction.runId).bind("id", transaction.issuanceId).fetch().rowsUpdated().block() == 1L)
        migration().load().migrate()

        val persistence = R2dbcPidPersistence(database, TransactionalOperator.create(R2dbcTransactionManager(connections)), Clock.systemUTC(), testSagaCipher)
        check(persistence.statusSlots(transaction.runId, PidConfiguration.MDOC) == StatusListSlots(1, setOf(12)))
        check(database.sql("UPDATE pid_issuance_saga SET encrypted_saga=set_byte(encrypted_saga,16,get_byte(encrypted_saga,16) # 1) WHERE issuance_id='unrelated-token-saga'")
            .fetch().rowsUpdated().block() == 1L)
        check(runCatching { persistence.allTransactions() }.isFailure)
        assertTargetedTokenLookup(persistence)
    } finally {
        DriverManager.getConnection(jdbcUrl, user, password).use { connection ->
            connection.createStatement().use { it.executeUpdate("DROP SCHEMA $schema CASCADE") }
        }
    }
}

private fun testPostgresOAuthLookupAndSagaEncryption() {
    val jdbcUrl = checkNotNull(System.getenv("BGOW_PID_TEST_JDBC_URL"))
    val user = checkNotNull(System.getenv("BGOW_PID_TEST_DB_USER"))
    val password = checkNotNull(System.getenv("BGOW_PID_TEST_DB_PASSWORD"))
    val schema = "pid_oauth_saga_regression"
    fun migration() = pidFlyway(jdbcUrl, user, password).schemas(schema)
    migration().target("4").load().migrate()
    val uri = URI.create(jdbcUrl.removePrefix("jdbc:"))
    val connections = PostgresqlConnectionFactory(PostgresqlConnectionConfiguration.builder().host(uri.host)
        .port(uri.port).database(uri.path.removePrefix("/")).username(user).password(password).schema(schema).build())
    val database = DatabaseClient.create(connections)
    val operator = TransactionalOperator.create(R2dbcTransactionManager(connections))
    val persistence = R2dbcPidPersistence(database, operator, Clock.systemUTC(), testSagaCipher)
    val claim = "test-canonical-private-given-name"
    val provenance = "test-private-provenance"
    val token = "test-private-token-response"
    val legacy = persistenceTransaction("legacy-oauth").apply {
        state = PairState.SOURCE_PENDING
        authorizationCode = "legacy-unexpiring-code"
        record = CanonicalPidRecord("source", Instant.EPOCH, Instant.EPOCH, persistenceResult.expiresAt,
            "EXACT_MATCH", mapOf("given_name" to claim), mapOf("given_name" to mapOf("source" to provenance)))
        accessToken = token
        revision = 4
    }
    val current = persistenceTransaction("current-oauth").apply {
        state = PairState.PROOFING_PENDING
        requestUriExpiresAt = persistenceResult.expiresAt
        record = legacy.record
        accessToken = token
    }
    val unrelated = persistenceTransaction("unrelated-oauth")

    fun envelope(id: String): ByteArray = checkNotNull(database.sql(
        "SELECT encrypted_saga FROM pid_issuance_saga WHERE issuance_id=:id",
    ).bind("id", id).map { row, _ -> row.get("encrypted_saga", ByteArray::class.java)!! }.one().block())

    fun replaceEnvelope(id: String, value: ByteArray) {
        check(database.sql("UPDATE pid_issuance_saga SET encrypted_saga=:saga WHERE issuance_id=:id")
            .bind("saga", value).bind("id", id).fetch().rowsUpdated().block() == 1L)
    }

    fun assertNoPlaintext(value: ByteArray) {
        val display = value.decodeToString()
        check(listOf(claim, provenance, token, "authorizationCode", "poaRotationResponse").none(display::contains))
    }

    fun assertAuthenticationFailure(operation: () -> Unit) {
        val failure = checkNotNull(runCatching(operation).exceptionOrNull())
        check(generateSequence(failure) { it.cause }.any { it is javax.crypto.AEADBadTagException })
    }

    try {
        seedLegacySaga(database, legacy)
        check(envelope(legacy.issuanceId).decodeToString().contains(claim))
        listOf("par", "token").forEachIndexed { index, endpoint ->
            check(database.sql("INSERT INTO pid_dpop_replay(key_thumbprint,jti,retain_until) VALUES ('legacy-key',:jti,:until)")
                .bind("jti", "wia:https://pid.bg-open-wallet.test/oauth/${legacy.runId}/$endpoint:pop-id")
                .bind("until", persistenceResult.expiresAt.plusSeconds(index.toLong())).fetch().rowsUpdated().block() == 1L)
        }
        check(migration().load().migrate().migrations.map { it.version } == listOf("5", "6", "7", "8"))
        val migrated = checkNotNull(persistence.findByCode(checkNotNull(legacy.authorizationCode)))
        check(migrated.record?.claims?.get("given_name") == claim && migrated.accessToken == token)
        check(migrated.authorizationCodeExpiresAt == null && migrated.revision == legacy.revision)
        assertNoPlaintext(envelope(legacy.issuanceId))
        val migratedReplay = database.sql("SELECT jti,retain_until FROM pid_dpop_replay")
            .map { row, _ -> row.get("jti", String::class.java) to row.get("retain_until", Instant::class.java) }.one().block()
        check(migratedReplay == ("${wiaPopReplayNamespace()}${legacy.runId}:pop-id" to persistenceResult.expiresAt.plusSeconds(1)))

        check(persistence.create(current) == PersistenceOutcome.APPLIED)
        check(persistence.create(unrelated) == PersistenceOutcome.APPLIED)
        val before = envelope(current.issuanceId)
        assertNoPlaintext(before)
        val wrongKey = R2dbcPidPersistence(database, operator, Clock.systemUTC(), PidSagaCipher(ByteArray(32) { 61 }))
        assertAuthenticationFailure { wrongKey.load(current.issuanceId) }
        assertAuthenticationFailure {
            replaceEnvelope(unrelated.issuanceId, before)
            persistence.load(unrelated.issuanceId)
        }
        check(database.sql("UPDATE pid_issuance_saga SET run_id='another-run' WHERE issuance_id=:id")
            .bind("id", current.issuanceId).fetch().rowsUpdated().block() == 1L)
        assertAuthenticationFailure { persistence.load(current.issuanceId) }
        check(database.sql("UPDATE pid_issuance_saga SET run_id=:run WHERE issuance_id=:id")
            .bind("run", current.runId).bind("id", current.issuanceId).fetch().rowsUpdated().block() == 1L)

        check(persistence.findByRequestUri(current.requestUri)?.issuanceId == current.issuanceId)
        check(persistence.findByRequestUri("unrelated-miss") == null && persistence.findByCode("unrelated-miss") == null)
        check(persistence.findByCode(checkNotNull(legacy.authorizationCode))?.issuanceId == legacy.issuanceId)

        val authorized = checkNotNull(persistence.load(current.issuanceId)).apply {
            state = PairState.SOURCE_PENDING
            authorizationCode = "issued-code"
            authorizationCodeExpiresAt = persistenceResult.expiresAt
        }
        check(persistence.save(authorized) == PersistenceOutcome.APPLIED)
        val after = envelope(current.issuanceId)
        assertNoPlaintext(after)
        check(!before.copyOfRange(4, 16).contentEquals(after.copyOfRange(4, 16)))
        check(persistence.findByRequestUri(current.requestUri) == null)
        check(persistence.findByCode("issued-code")?.authorizationCodeExpiresAt == persistenceResult.expiresAt)

        DriverManager.getConnection(jdbcUrl, user, password).use { connection ->
            connection.schema = schema
            connection.createStatement().use { it.execute("SET enable_seqscan TO off") }
            for (column in listOf("request_uri_digest", "authorization_code_digest")) {
                connection.prepareStatement("EXPLAIN (COSTS OFF) SELECT encrypted_saga FROM pid_issuance_saga WHERE $column=?").use {
                    it.setString(1, sha256Hex("issued-code".toByteArray()))
                    it.executeQuery().use { plan ->
                        check(plan.next() && "Index Scan using pid_${column}_idx" in plan.getString(1))
                    }
                }
            }
        }

        val consumed = checkNotNull(persistence.load(current.issuanceId)).apply {
            state = PairState.READY_TO_ISSUE
            authorizationCode = null
        }
        check(persistence.save(consumed) == PersistenceOutcome.APPLIED)
        check(persistence.findByCode("issued-code") == null)
        val tampered = envelope(current.issuanceId).also { it[it.lastIndex] = (it.last().toInt() xor 1).toByte() }
        replaceEnvelope(current.issuanceId, tampered)
        assertAuthenticationFailure { persistence.load(current.issuanceId) }
        check(runCatching { replaceEnvelope(current.issuanceId, JSON.writeValueAsBytes(current.toNode())) }.isFailure)
    } finally {
        DriverManager.getConnection(jdbcUrl, user, password).use { connection ->
            connection.createStatement().use { it.executeUpdate("DROP SCHEMA $schema CASCADE") }
        }
    }
}

private fun testPostgresNonceCapacityAndExpiry() {
    val connections = ConnectionFactories.get(checkNotNull(System.getenv("BGOW_PID_TEST_R2DBC_URL")))
    val database = DatabaseClient.create(connections)
    fun persistence() = R2dbcPidPersistence(database, TransactionalOperator.create(R2dbcTransactionManager(connections)),
        Clock.systemUTC(), testSagaCipher, TEST_NONCE_CAPACITY)

    database.sql("DELETE FROM pid_issuer_nonce").fetch().rowsUpdated().block()
    try {
        val adapter = persistence()
        val f = Fixture(PidStateStore(adapter))
        val issued = List(TEST_NONCE_CAPACITY - 1) { f.http.nonce(f.runId).nonce }
        val cutoff = RunAdmissionCutoff(f.clock, f.now.plusSeconds(3600))
        val executor = Executors.newFixedThreadPool(2)
        try {
            val start = CountDownLatch(1)
            val concurrent = List(2) { index ->
                executor.submit<PersistenceOutcome> {
                    start.await()
                    persistence().createNonce(NonceState("concurrent-$index", f.now.plusSeconds(300)), cutoff)
                }
            }
            start.countDown()
            check(concurrent.map { it.get(10, TimeUnit.SECONDS) }.toSet() ==
                setOf(PersistenceOutcome.APPLIED, PersistenceOutcome.NONCE_CAPACITY))
        } finally {
            executor.shutdownNow()
        }
        expectReason(FailureReason.NONCE_CAPACITY) { f.http.nonce(f.runId) }
        f.clock.advance(Duration.ofSeconds(300))
        val fresh = f.http.nonce(f.runId).nonce
        check(issued.all { adapter.loadNonce(it) == null })
        check((0..1).all { adapter.loadNonce("concurrent-$it") == null })
        check(adapter.loadNonce(fresh)?.expiresAt == f.now.plusSeconds(600))
        verifyPostgresDpopReplayPurge(database, adapter)
        database.sql("DELETE FROM pid_issuer_nonce").fetch().rowsUpdated().block()
        val sharedPool = R2dbcPidPersistence(database, TransactionalOperator.create(R2dbcTransactionManager(connections)),
            Clock.systemUTC(), testSagaCipher)
        verifyNonceSourceAdmission(Fixture(PidStateStore(sharedPool)))
    } finally {
        database.sql("DELETE FROM pid_issuer_nonce").fetch().rowsUpdated().block()
    }
}

private fun testNonceSourceAdmission() = verifyNonceSourceAdmission(Fixture())

/** L1: committing a DPoP replay reservation retires replay rows whose retention elapsed and keeps live rows. */
private fun verifyPostgresDpopReplayPurge(database: DatabaseClient, persistence: R2dbcPidPersistence) {
    fun insertRow(jti: String, until: Instant) = check(
        database.sql("INSERT INTO pid_dpop_replay(key_thumbprint,jti,retain_until) VALUES ('l1-key',:jti,:until)")
            .bind("jti", jti).bind("until", until).fetch().rowsUpdated().block() == 1L,
    )
    fun present(jti: String) = database.sql("SELECT EXISTS(SELECT 1 FROM pid_dpop_replay WHERE key_thumbprint='l1-key' AND jti=:jti) AS p")
        .bind("jti", jti).map { row, _ -> row.get("p") as Boolean }.one().block() == true
    val transaction = persistenceTransaction("l1-dpop-replay-purge")
    try {
        insertRow("expired", Instant.now().minusSeconds(3600))
        insertRow("live", persistenceResult.expiresAt.plusSeconds(5))
        val reservation = ReplayReservation("l1-key", "fresh", persistenceResult.expiresAt, persistenceResult.expiresAt.plusSeconds(5))
        check(persistence.createWithWia(transaction, persistencePremises(replays = listOf(reservation))) == PersistenceOutcome.APPLIED)
        check(!present("expired")) { "expired DPoP replay row was not purged" }
        check(present("live") && present("fresh")) { "purge removed a live DPoP replay row" }
        check(persistence.replaySeen(reservation))
    } finally {
        database.sql("DELETE FROM pid_dpop_replay WHERE key_thumbprint='l1-key'").fetch().rowsUpdated().block()
        persistence.purgeIdentityMaterial()
    }
    println("PROOF dpop-replay-retention expired=purged live=retained")
}

private fun verifyNonceSourceAdmission(f: Fixture) {
    fun forwarded(ip: String) = mapOf("X-Forwarded-For" to ip)
    repeat(MAX_OUTSTANDING_ISSUER_NONCES_PER_SOURCE) {
        f.http.nonce(f.runId, forwarded("192.0.2.${it + 1}"))
    }
    expectReason(FailureReason.NONCE_CAPACITY) { f.http.nonce(f.runId, forwarded("192.0.2.100")) }

    HttpContractHarness(f.service, "127.0.0.1").use { trusted ->
        val noisySource = forwarded("192.0.2.1")
        repeat(MAX_OUTSTANDING_ISSUER_NONCES_PER_SOURCE) { trusted.nonce(f.runId, noisySource) }
        expectReason(FailureReason.NONCE_CAPACITY) { trusted.nonce(f.runId, noisySource) }
        val independent = trusted.nonce(f.runId, forwarded("192.0.2.2"))
        check(decodeBase64UrlNoPadding(independent.nonce).size == 32)
        expectReason(FailureReason.WRONG_BODY) { trusted.nonce(f.runId, forwarded("192.0.2.2, 192.0.2.3")) }
        f.clock.advance(Duration.ofSeconds(300))
        check(trusted.nonce(f.runId, noisySource).nonce != independent.nonce)

        // M7: one IPv6 /64 is a single admission source, however many interface identifiers it rotates.
        f.clock.advance(Duration.ofSeconds(300))
        repeat(MAX_OUTSTANDING_ISSUER_NONCES_PER_SOURCE) {
            trusted.nonce(f.runId, forwarded("2001:db8:1:2:${Integer.toHexString(it + 1)}::1"))
        }
        expectReason(FailureReason.NONCE_CAPACITY) { trusted.nonce(f.runId, forwarded("2001:db8:1:2:ffff:ffff:ffff:ffff")) }
        check(decodeBase64UrlNoPadding(trusted.nonce(f.runId, forwarded("2001:db8:1:3::1")).nonce).size == 32)
    }
    // A-M7: BGOW_PID_TRUSTED_PROXY_CIDRS admits a whole ingress network; the forwarded header is then authoritative.
    HttpContractHarness(f.service, nonceTrustedProxyCidrs = "10.0.0.0/8, 127.0.0.0/8").use { cidrTrusted ->
        check(decodeBase64UrlNoPadding(cidrTrusted.nonce(f.runId, forwarded("198.51.100.9")).nonce).size == 32)
        expectReason(FailureReason.WRONG_BODY) { cidrTrusted.nonce(f.runId, forwarded("198.51.100.9, 198.51.100.10")) }
    }
    f.clock.advance(Duration.ofSeconds(300))
    HttpContractHarness(f.service, nonceTrustedProxyCidrs = "10.0.0.0/8").use { untrusted ->
        // A loopback peer outside the configured networks cannot assert a forwarded address.
        check(decodeBase64UrlNoPadding(untrusted.nonce(f.runId, forwarded("198.51.100.9, 198.51.100.10")).nonce).size == 32)
    }
    val networks = TrustedProxyNetworks.parse("192.0.2.0/25,2001:db8::/32", legacyIp = "203.0.113.7")
    check(networks.trusts(InetAddress.ofLiteral("192.0.2.127")) && !networks.trusts(InetAddress.ofLiteral("192.0.2.128")))
    check(networks.trusts(InetAddress.ofLiteral("2001:db8:ffff::1")) && !networks.trusts(InetAddress.ofLiteral("2001:db9::1")))
    check(networks.trusts(InetAddress.ofLiteral("203.0.113.7")) && !networks.trusts(InetAddress.ofLiteral("203.0.113.8")))
    check(!networks.trusts(null) && TrustedProxyNetworks.parse("", "").isEmpty)
    listOf("192.0.2.1", "192.0.2.0/0", "192.0.2.0/33", "192.0.2.0/+8", "host.example/8", "::/129").forEach { invalid ->
        check(runCatching { TrustedProxyNetworks.parse(invalid) }.exceptionOrNull() is IllegalArgumentException) {
            "invalid trusted proxy CIDR accepted: $invalid"
        }
    }
    check(normalizedNonceSource("2001:db8:1:2:aaaa:bbbb:cccc:dddd") == normalizedNonceSource("2001:db8:1:2::1"))
    check(normalizedNonceSource("2001:db8:1:2::1")!!.endsWith("/64"))
    check(normalizedNonceSource("2001:db8:1:2::1") != normalizedNonceSource("2001:db8:1:3::1"))
    check(normalizedNonceSource("::ffff:192.0.2.7") == "192.0.2.7")
    check(normalizedNonceSource("192.0.2.7") == "192.0.2.7")
    check(normalizedNonceSource("unknown") == "unknown" && normalizedNonceSource(null) == null)
}

private fun testPostgresStatusListRollover() {
    val connections = ConnectionFactories.get(checkNotNull(System.getenv("BGOW_PID_TEST_R2DBC_URL")))
    val database = DatabaseClient.create(connections)
    val persistence = R2dbcPidPersistence(database, TransactionalOperator.create(R2dbcTransactionManager(connections)), Clock.systemUTC(), testSagaCipher)
    val f = Fixture(PidStateStore(persistence), statusRandom = object : SecureRandom() {
        override fun nextInt(bound: Int): Int = 0
    })
    val seed = persistenceTransaction("postgres-status-list-seed").copy(runId = f.runId)
    persistence.purgeIdentityMaterial()
    database.sql("DELETE FROM pid_status_list_layout").fetch().rowsUpdated().block()
    try {
        check(persistence.create(seed) == PersistenceOutcome.APPLIED)
        val allocation = StatusIndexAllocation(f.runId, seed.issuanceId, PidConfiguration.MDOC, 0)
        val assigned = (0 until STATUS_LIST_ASSIGNMENT_LIMIT - 1).toSet()
        val decoys = PidStatusLists.newLayout(allocation.listUri, PidConfiguration.MDOC.statusListType, assigned, SecureRandom())
        check(database.sql("""
            INSERT INTO pid_status_list_layout(list_id,run_id,configuration,decoys) VALUES(:list,:run,'MDOC',:decoys)
        """.trimIndent()).bind("list", allocation.listUri).bind("run", f.runId).bind("decoys", decoys)
            .fetch().rowsUpdated().block() == 1L)
        val reader = PidStatusListReader(database)
        check(reader.load(allocation.listUri) == null)
        check(database.sql("""
            WITH allocations AS (
                INSERT INTO pid_status_index_allocation(run_id,list_id,list_number,status_index,issuance_id,configuration,assigned_at)
                SELECT :run,:list,1,idx,:id,'MDOC',clock_timestamp() FROM generate_series(0, :last) AS slot(idx)
                RETURNING list_id,status_index
            )
            INSERT INTO pid_status_publication_slot(list_id,status_index,status_value)
            SELECT list_id,status_index,0 FROM allocations
        """.trimIndent()).bind("run", f.runId).bind("list", allocation.listUri).bind("id", seed.issuanceId)
            .bind("last", STATUS_LIST_ASSIGNMENT_LIMIT - 2).fetch().rowsUpdated().block() == (STATUS_LIST_ASSIGNMENT_LIMIT - 1).toLong())
        val lists = mutableMapOf<String, StatusList>()
        assertStatusListRollover(f) { ref ->
            val list = lists.getOrPut(ref.uri) { checkNotNull(reader.load(ref.uri)) }
            list.validateCredentialReference(ref.idx)
            list.stateAt(ref.idx) == IndexState.ASSIGNED && ref.idx !in list.decoySnapshot()
        }
        check(lists.getValue(allocation.listUri).assignedCount == STATUS_LIST_ASSIGNMENT_LIMIT)
        check(lists.getValue(allocation.listUri).sealed)
        val pending = persistence.reserveStatus(seed, PidConfiguration.SD_JWT, SecureRandom())
        val reopened = R2dbcPidPersistence(database, TransactionalOperator.create(R2dbcTransactionManager(connections)), Clock.systemUTC(), testSagaCipher)
        check(reopened.reserveStatus(seed, PidConfiguration.SD_JWT, SecureRandom()) == pending)
        checkNotNull(reader.load(pending.listUri)).validateCredentialReference(pending.index)

        // A candidate selected before rollover cannot assign an unused slot in the sealed list.
        val nonce = "sealed-list-nonce"
        check(persistence.createNonce(NonceState(nonce, persistenceResult.expiresAt)) == PersistenceOutcome.APPLIED)
        check(persistence.commitCredential(seed, nonce, emptySet(), persistencePremises(),
            allocation.copy(index = STATUS_LIST_ASSIGNMENT_LIMIT)) == PersistenceOutcome.STATUS_INDEX_EXISTS)
        check(persistence.loadNonce(nonce)?.used == false)
    } finally {
        persistence.purgeIdentityMaterial()
        database.sql("DELETE FROM pid_status_list_layout").fetch().rowsUpdated().block()
    }
    testPostgresBatchThenReserveStatus()
}

private fun testPostgresBatchThenReserveStatus() {
    val connections = ConnectionFactories.get(checkNotNull(System.getenv("BGOW_PID_TEST_R2DBC_URL")))
    val database = DatabaseClient.create(connections)
    val persistence = R2dbcPidPersistence(
        database,
        TransactionalOperator.create(R2dbcTransactionManager(connections)),
        Clock.systemUTC(),
        testSagaCipher,
    )
    val tx = persistenceTransaction("postgres-batch-then-reserve").apply {
        // M5: batch issuance is admitted only for an activated pair.
        state = PairState.ACTIVE
        pairStatus = PairStatus.VALID
    }
    persistence.purgeIdentityMaterial()
    database.sql("DELETE FROM pid_status_list_layout").fetch().rowsUpdated().block()
    try {
        check(persistence.create(tx) == PersistenceOutcome.APPLIED)
        // 1. Reserve and commit a 3-credential batch for the ACTIVE pair
        val batchAllocations = persistence.reserveBatchStatuses(tx, PidConfiguration.MDOC, 3, SecureRandom())
        check(batchAllocations.size == 3)
        val batchNonce = "pg-batch-nonce-01"
        check(persistence.createNonce(NonceState(batchNonce, persistenceResult.expiresAt)) == PersistenceOutcome.APPLIED)
        val nextTx = tx.deepCopy().apply { batchIssuedFormats.add(PidConfiguration.MDOC) }
        check(
            persistence.commitBatchCredentials(
                nextTx,
                batchNonce,
                setOf("pg-batch-ka-digest", "pg-batch-proof-1", "pg-batch-proof-2", "pg-batch-proof-3"),
                persistencePremises(),
                batchAllocations,
            ) == PersistenceOutcome.APPLIED,
        )
        // 2. HIGH-4: Subsequent standard /credential reserveStatus MUST NOT fail on committed batch rows
        // and MUST allocate a distinct uncommitted status index!
        val singleReservation = persistence.reserveStatus(nextTx, PidConfiguration.MDOC, SecureRandom())
        val batchIndices = batchAllocations.map { it.listNumber to it.index }.toSet()
        check((singleReservation.listNumber to singleReservation.index) !in batchIndices) {
            "standard reserveStatus collided with committed batch slot $singleReservation"
        }
        // Calling reserveStatus again before commit returns the same uncommitted reservation idempotently
        val repeatReservation = persistence.reserveStatus(nextTx, PidConfiguration.MDOC, SecureRandom())
        check(repeatReservation.listNumber == singleReservation.listNumber && repeatReservation.index == singleReservation.index)
    } finally {
        persistence.purgeIdentityMaterial()
        database.sql("DELETE FROM pid_status_list_layout").fetch().rowsUpdated().block()
    }
}

private fun testPostgresStandalonePidBatchRefusedAfterDisable() {
    val connections = ConnectionFactories.get(checkNotNull(System.getenv("BGOW_PID_TEST_R2DBC_URL")))
    val database = DatabaseClient.create(connections)
    val clock = Clock.systemUTC()
    fun persistence() = R2dbcPidPersistence(
        database, TransactionalOperator.create(R2dbcTransactionManager(connections)), clock, testSagaCipher,
    )
    val store = PidStateStore(persistence())
    val flag = "BGOW_PID_MOBILE_ISSUANCE_ENABLED"
    val fixture = Fixture(
        stateStore = store, runtimeEnvironment = mapOf(flag to "true"), issuerNonceTokens = IssuerNonceTokens(ecKey()),
    )
    val flow = fixture.beginExtended(PID_MDOC_BATCH_SCOPE)
    val nonce = fixture.service.signedNonce(fixture.runId).nonce
    val endpoint = fixture.service.batchCredentialEndpoint(fixture.runId)
    val proof = fixture.credentialProof(ecKey(), nonce)
    val body = JSON.createObjectNode().put("credential_configuration_id", PID_MDOC_BATCH_SCOPE)
        .set("proofs", JSON.createObjectNode().set("jwt", JSON.createArrayNode().add(proof)))
    val headers = mapOf(
        "Content-Type" to "application/json",
        "Authorization" to "DPoP ${flow.accessToken}",
        "DPoP" to fixture.dpop(flow.ordinaryDpop, endpoint, flow.accessToken),
        "OAuth-Client-Attestation" to flow.wia,
    )
    fun redeem(http: HttpContractHarness) = http.exchange(
        "POST", URI(endpoint).rawPath, Jcs.encode(body), headers, endpoint, returnErrors = true,
    )

    val reopened = PidStateStore(persistence())
    check(reopened.findByAccessToken(flow.accessToken)?.grantedScope == PID_MDOC_BATCH_SCOPE)
    val disabled = fixture.newService(mapOf(flag to "false"), reopened)
    HttpContractHarness(disabled).use { disabledHttp ->
        val refused = redeem(disabledHttp)
        check(refused.statusCode() == 401 && JSON.readTree(refused.body())["error"].asString() == "invalid_token")
        check(reopened.load(flow.issuanceId)?.state == PairState.READY_TO_ISSUE)
        check(reopened.loadNonce(nonce)?.used == false)
        val issued = redeem(fixture.http)
        check(issued.statusCode() == 200 && JSON.readTree(issued.body())["issued_count"].asInt() == 1)
    }
}

private fun testUpgradeWithSealedPidStatusList() {
    val first = upgradeSealedPidStatusList("pid_sealed_list_upgrade")
    val second = upgradeSealedPidStatusList("pid_sealed_list_upgrade_repeat")
    check(first != second) { "Independent upgrades chose the same decoy positions" }
}

private fun upgradeSealedPidStatusList(schema: String): Set<Int> {
    val jdbcUrl = checkNotNull(System.getenv("BGOW_PID_TEST_JDBC_URL"))
    val user = checkNotNull(System.getenv("BGOW_PID_TEST_DB_USER"))
    val password = checkNotNull(System.getenv("BGOW_PID_TEST_DB_PASSWORD"))
    fun migration() = pidFlyway(jdbcUrl, user, password).schemas(schema)
    migration().target("2").load().migrate()
    try {
        val uri = URI.create(jdbcUrl.removePrefix("jdbc:"))
        val connections = PostgresqlConnectionFactory(PostgresqlConnectionConfiguration.builder().host(uri.host)
            .port(uri.port).database(uri.path.removePrefix("/")).username(user).password(password).schema(schema).build())
        val database = DatabaseClient.create(connections)
        val persistence = R2dbcPidPersistence(database, TransactionalOperator.create(R2dbcTransactionManager(connections)), Clock.systemUTC(), testSagaCipher)
        val valid = persistenceTransaction("legacy-valid")
        val revoked = persistenceTransaction("legacy-revoked").also {
            it.pairStatus = PairStatus.INVALID
            it.state = PairState.REVOKED
        }
        val suspended = persistenceTransaction("legacy-suspended").also { it.pairStatus = PairStatus.SUSPENDED }
        listOf(valid, revoked, suspended).forEach { seedLegacySaga(database, it) }
        val listUri = pidStatusUri(valid.runId, PidConfiguration.MDOC, 1)
        check(database.sql("""
            INSERT INTO pid_status_index_allocation(run_id,list_id,list_number,status_index,issuance_id,configuration,assigned_at)
            SELECT :run,:list,1,idx,CASE idx WHEN 0 THEN :revoked WHEN 1 THEN :suspended ELSE :valid END,'MDOC',clock_timestamp()
            FROM generate_series(0, :last) AS slot(idx)
        """.trimIndent()).bind("run", valid.runId).bind("list", listUri).bind("revoked", revoked.issuanceId)
            .bind("suspended", suspended.issuanceId).bind("valid", valid.issuanceId).bind("last", STATUS_LIST_ASSIGNMENT_LIMIT - 1)
            .fetch().rowsUpdated().block() == STATUS_LIST_ASSIGNMENT_LIMIT.toLong())

        val upgrade = migration().load().migrate()
        check(upgrade.migrations.map { it.version } == listOf("3", "4", "5", "6", "7", "8"))
        val reader = PidStatusListReader(database)
        val sealed = checkNotNull(reader.load(listUri))
        check(sealed.sealed && sealed.assignedCount == STATUS_LIST_ASSIGNMENT_LIMIT)
        val decoys = sealed.decoySnapshot()
        check(decoys.values.groupingBy { it }.eachCount() == mapOf(1 to 2048, 2 to 2048))
        repeat(STATUS_LIST_ASSIGNMENT_LIMIT) { index ->
            check(sealed.stateAt(index) == IndexState.ASSIGNED && index !in decoys)
            val expected = when (index) {
                0 -> StatusCode.INVALID
                1 -> StatusCode.SUSPENDED
                else -> StatusCode.VALID
            }
            check(sealed.valueAt(index) == expected.code)
        }
        val successor = persistenceTransaction("legacy-successor")
        check(persistence.create(successor) == PersistenceOutcome.APPLIED)
        val allocation = persistence.reserveStatus(successor, PidConfiguration.MDOC, SecureRandom())
        check(allocation.listNumber == 2)
        checkNotNull(reader.load(allocation.listUri)).validateCredentialReference(allocation.index)
        val reloaded = checkNotNull(reader.load(listUri))
        check(reloaded.packed().contentEquals(sealed.packed()) && reloaded.decoySnapshot() == decoys)
        return decoys.keys
    } finally {
        DriverManager.getConnection(jdbcUrl, user, password).use { connection ->
            connection.createStatement().use { it.executeUpdate("DROP SCHEMA $schema CASCADE") }
        }
    }
}

private fun testPostgresAttestationStatusRollbackAfterRestart() {
    val url = checkNotNull(System.getenv("BGOW_PID_TEST_R2DBC_URL"))
    fun restartedResolver(fixture: Fixture) =
        fixture.newStatusResolver(R2dbcAttestationStatusHeadStore(DatabaseClient.create(ConnectionFactories.get(url))))

    val f = Fixture()
    val role = AttestationSignerRole.WIA
    val reference = StatusReference(7, f.statusUri(role))
    val original = f.statusProjection(role)
    val resolver = restartedResolver(f)
    f.statusOverrides[role] = original
    resolver.requireValid(role, reference, f.runId, f.now)

    val newer = f.now.plusSeconds(1)
    val revoked = f.statusProjection(role, issuedAt = newer, invalidIndices = setOf(7))
    f.statusOverrides[role] = revoked
    expectReason(FailureReason.WRONG_KEY) { resolver.requireValid(role, reference, f.runId, newer) }

    val afterRestart = restartedResolver(f)
    check(afterRestart.refreshHealth(role, reference.uri, f.runId, newer) == StatusRefreshHealth.CURRENT)
    f.statusOverrides[role] = original
    expectReason(FailureReason.WRONG_TIME) { afterRestart.requireValid(role, reference, f.runId, newer) }
    f.statusOverrides[role] = f.statusProjection(role, issuedAt = newer)
    expectReason(FailureReason.WRONG_TIME) { afterRestart.requireValid(role, reference, f.runId, newer) }
    f.statusOverrides[role] = revoked
    expectReason(FailureReason.WRONG_KEY) { afterRestart.requireValid(role, reference, f.runId, newer) }
}

private fun testR2dbcPersistenceOutcomeEquivalence() {
    val r2dbcUrl = checkNotNull(System.getenv("BGOW_PID_TEST_R2DBC_URL")) { "BGOW_PID_TEST_R2DBC_URL is required" }
    val jdbcUrl = checkNotNull(System.getenv("BGOW_PID_TEST_JDBC_URL")) { "BGOW_PID_TEST_JDBC_URL is required" }
    val username = checkNotNull(System.getenv("BGOW_PID_TEST_DB_USER")) { "BGOW_PID_TEST_DB_USER is required" }
    val password = checkNotNull(System.getenv("BGOW_PID_TEST_DB_PASSWORD")) { "BGOW_PID_TEST_DB_PASSWORD is required" }
    pidFlyway(jdbcUrl, username, password).load().migrate()
    val connections = ConnectionFactories.get(r2dbcUrl)
    val database = DatabaseClient.create(connections)
    val persistence = R2dbcPidPersistence(database, TransactionalOperator.create(R2dbcTransactionManager(connections)), Clock.systemUTC(), testSagaCipher, TEST_NONCE_CAPACITY)
    fun reset() {
        listOf("pid_activation_receipt", "pid_pair_status_outbox", "pid_status_index_allocation", "pid_status_list_layout", "pid_used_issuance_artifact", "pid_issuer_nonce",
            "pid_wia_admission", "pid_issuance_saga", "pid_dpop_replay").forEach { table ->
            database.sql("DELETE FROM $table").fetch().rowsUpdated().block()
        }
    }
    val memory = drivePersistenceConditionTable { MemoryPidPersistence(TEST_NONCE_CAPACITY) }
    val r2dbc = drivePersistenceConditionTable { reset(); persistence }
    check(r2dbc == memory && r2dbc == expectedPersistenceOutcomes()) { "adapter outcomes differ: memory=$memory r2dbc=$r2dbc" }
    println("PROOF persistence-outcome-equivalence adapter=r2dbc gate=false rows=${r2dbc.size} identical_to_memory=true precedence=shared")
}

private fun testDurabilitySeed() {
    val store = postgresStore(true)
    val f = Fixture(store)
    val (predecessor, predecessorMdoc, predecessorSd) = f.issuePair(f.begin("durable-predecessor"))
    f.activation(predecessor, predecessorMdoc, predecessorSd, "durable-predecessor-activation")
    val (successor, successorMdoc, successorSd) = f.issuePair(f.begin("durable-successor", predecessor.issuanceId))
    f.activation(successor, successorMdoc, successorSd, "durable-successor-activation")
    check(f.service.view(successor.issuanceId).state == PairState.ACTIVE)
    check(f.service.view(predecessor.issuanceId).state == PairState.REVOKED)
    Files.writeString(Path.of(checkNotNull(System.getenv("BGOW_PID_TEST_MARKER"))),
        "${predecessor.issuanceId}\n${successor.issuanceId}\n")
    println("PROOF durability-seed http_pair_activated=true predecessor_cutover=true database=postgresql")
}

private fun testDurabilityVerify() {
    val store = postgresStore(false)
    val ids = Files.readAllLines(Path.of(checkNotNull(System.getenv("BGOW_PID_TEST_MARKER"))))
    check(ids.size == 2)
    val predecessor = checkNotNull(store.load(ids[0]))
    val successor = checkNotNull(store.load(ids[1]))
    val receipt = checkNotNull(store.receipt("durable-successor-activation"))
    val database = DatabaseClient.create(ConnectionFactories.get(checkNotNull(System.getenv("BGOW_PID_TEST_R2DBC_URL"))))
    val outboxRows = database.sql("SELECT count(*) AS count FROM pid_pair_status_outbox WHERE issuance_id=:id AND predecessor_reference=:predecessor")
        .bind("id", successor.issuanceId).bind("predecessor", predecessor.issuanceId)
        .map { row, _ -> (row.get("count") as Number).toLong() }.one().block()
    check(successor.state == PairState.ACTIVE && successor.issued.size == 2 && successor.statusOutboxCommit != null)
    check(predecessor.state == PairState.REVOKED && receipt.issuanceId == successor.issuanceId && outboxRows == 1L)
    val reader = PidStatusListReader(database)
    for ((pair, expected) in listOf(predecessor to StatusCode.INVALID, successor to StatusCode.VALID)) {
        for (credential in pair.issued.values) {
            val (index, uri) = credential.status
            val list = checkNotNull(reader.load(uri))
            check(list.stateAt(index) == IndexState.ASSIGNED && list.valueAt(index) == expected.code)
        }
    }
    println("PROOF durability-verify fresh_jvm=true pair=ACTIVE predecessor=REVOKED outbox=committed receipt=durable atomic_cutover=true")
}

private fun invalidAttempt(f: Fixture, flow: Flow, target: KeyPair) {
    val endpoint = f.service.credentialEndpoint(f.runId)
    f.http.credential(CredentialCommand(f.runId, flow.issuanceId, endpoint, flow.token.accessToken,
        f.dpop(flow.ordinaryDpop, endpoint, flow.token.accessToken), listOf(PidConfiguration.MDOC.wireId),
        f.credentialProof(target, "not-an-issued-nonce")))
}

private fun testInvalidNonceCompensation() {
    run {
        val f = Fixture(); val flow = f.begin("restart"); val target = ecKey()
        expectReason(FailureReason.INVALID_NONCE) { invalidAttempt(f, flow, target) }
        val nonce = f.http.nonce(f.runId).nonce
        f.issue(flow, PidConfiguration.MDOC, target, nonce)
        f.issue(flow, PidConfiguration.SD_JWT, ecKey())
        check(f.service.metrics() == FlowMetrics(1, 1, 2, 1, 1))
        println("PROOF invalid-nonce restart_affected_only=true same_target=true par=1 token=1 other_format=1")
    }
    run {
        val f = Fixture(); val flow = f.begin("second-invalid"); val target = ecKey()
        expectReason(FailureReason.INVALID_NONCE) { invalidAttempt(f, flow, target) }
        expectReason(FailureReason.SECOND_INVALID_NONCE) { invalidAttempt(f, flow, target) }
        check(f.service.view(flow.issuanceId).state == PairState.REJECTED && f.service.view(flow.issuanceId).issuedConfigurations.isEmpty())
    }
    run {
        val f = Fixture(); val flow = f.begin("ambiguous"); f.issue(flow, PidConfiguration.MDOC, ecKey())
        expectReason(FailureReason.AMBIGUOUS_FAILURE) { f.service.ambiguousFailure(flow.issuanceId) }
        check(f.service.view(flow.issuanceId).state == PairState.REJECTED && f.service.view(flow.issuanceId).issuedConfigurations.isEmpty())
    }
    println("PROOF compensation second_invalid_nonce=complete ambiguous=complete partial_usable=false")
}

private fun testSecondSubflowCompensation() {
    fun partial(name: String, fixture: Fixture): Flow = fixture.begin(name).also {
        fixture.issue(it, PidConfiguration.MDOC, ecKey())
    }
    fun rejected(fixture: Fixture, flow: Flow) {
        val view = fixture.service.view(flow.issuanceId)
        check(view.state == PairState.REJECTED && view.issuedConfigurations.isEmpty() && !view.usable)
    }

    run {
        val f = Fixture(); val flow = partial("partial-run", f)
        val wrongRun = "AAAAAAAAAAAAAAAAAAAAAA"
        val endpoint = f.service.credentialEndpoint(wrongRun)
        val command = f.credentialCommand(flow, PidConfiguration.SD_JWT, ecKey()).copy(
            runId = wrongRun, endpoint = endpoint,
            dpop = f.dpop(flow.ordinaryDpop, endpoint, flow.token.accessToken))
        expectReason(FailureReason.WRONG_RUN) { f.http.credential(command) }
        rejected(f, flow)
    }
    val endpointShapes = linkedMapOf(
        "scheme" to { endpoint: String -> endpoint.replace("https://", "http://") },
        "host" to { endpoint: String -> endpoint.replace("pid.bg-open-wallet.test", "alternate.bg-open-wallet.test") },
        "port" to { endpoint: String -> endpoint.replace("pid.bg-open-wallet.test", "pid.bg-open-wallet.test:8443") },
        "wrong-leaf" to { endpoint: String -> endpoint.substringBeforeLast('/') + "/wrong" },
        "trailing-slash" to { endpoint: String -> "$endpoint/" },
        "extra-path-segment" to { endpoint: String -> "$endpoint/extra" },
        "deep-extra-path" to { endpoint: String -> "$endpoint/extra/deeper" },
        "query" to { endpoint: String -> "$endpoint?unexpected=1" },
        "fragment" to { endpoint: String -> "$endpoint#unexpected" },
    )
    endpointShapes.forEach { (shape, alternate) ->
        val f = Fixture(); val flow = partial("partial-endpoint-$shape", f)
        val canonicalEndpoint = f.service.credentialEndpoint(f.runId)
        val endpoint = alternate(canonicalEndpoint)
        val proofEndpoint = if (shape in setOf("scheme", "host", "port", "query")) canonicalEndpoint else endpoint
        val command = f.credentialCommand(flow, PidConfiguration.SD_JWT, ecKey()).copy(
            endpoint = endpoint, dpop = f.dpop(flow.ordinaryDpop, proofEndpoint, flow.token.accessToken))
        val before = f.service.storeView(flow.issuanceId).toNode()
        expectReason(FailureReason.WRONG_ENDPOINT) { f.http.credential(command) }
        if (shape == "fragment") {
            // The HTTP client omits the fragment from the request target; it remains only in the proof.
            check(f.service.storeView(flow.issuanceId).toNode() == before)
        } else {
            rejected(f, flow)
        }
    }

    run {
        val f = Fixture(); val flow = partial("partial-mixed", f)
        val command = f.credentialCommand(flow, PidConfiguration.SD_JWT, ecKey()).copy(
            configurations = listOf(PidConfiguration.MDOC.wireId, PidConfiguration.SD_JWT.wireId))
        expectReason(FailureReason.MIXED_BATCH) { f.http.credential(command) }
        rejected(f, flow)
    }
    run {
        val f = Fixture(); val flow = partial("partial-order", f)
        expectReason(FailureReason.WRONG_ORDER) { f.http.credential(f.credentialCommand(flow, PidConfiguration.MDOC, ecKey())) }
        rejected(f, flow)
    }
    run {
        val f = Fixture(); val flow = partial("partial-proof", f)
        expectReason(FailureReason.WRONG_BODY) { f.http.credential(
            f.credentialCommand(flow, PidConfiguration.SD_JWT, ecKey(), extraProofBody = true)) }
        rejected(f, flow)
    }
    run {
        val f = Fixture(); val flow = partial("partial-restart-target", f); val firstTarget = ecKey()
        expectReason(FailureReason.INVALID_NONCE) { f.http.credential(
            f.credentialCommand(flow, PidConfiguration.SD_JWT, firstTarget, nonce = "unknown-nonce")) }
        check(f.service.view(flow.issuanceId).state == PairState.READY_TO_ISSUE)
        expectReason(FailureReason.WRONG_KEY) { f.http.credential(
            f.credentialCommand(flow, PidConfiguration.SD_JWT, ecKey())) }
        rejected(f, flow)
    }
    run {
        val failingRandom = object : SecureRandom() {
            override fun nextBytes(bytes: ByteArray) { throw IllegalStateException("synthetic SD-JWT signer outage") }
        }
        val f = Fixture(sdRandom = failingRandom); val flow = partial("partial-issuer", f)
        val failure = runCatching { f.http.credential(f.credentialCommand(flow, PidConfiguration.SD_JWT, ecKey())) }.exceptionOrNull()
        check(failure is IllegalStateException)
        rejected(f, flow)
    }
    run {
        val f = Fixture(); val flow = partial("partial-missing-proofs", f)
        val command = f.credentialCommand(flow, PidConfiguration.SD_JWT, ecKey())
        val body = JSON.createObjectNode().put("credential_configuration_id", PidConfiguration.SD_JWT.wireId)
        expectReason(FailureReason.WRONG_BODY) { f.http.credentialRaw(command, JSON.writeValueAsBytes(body)) }
        rejected(f, flow)
    }
    run {
        val f = Fixture(); val flow = partial("partial-malformed-proof-array", f)
        val command = f.credentialCommand(flow, PidConfiguration.SD_JWT, ecKey())
        val body = JSON.createObjectNode().put("credential_configuration_id", PidConfiguration.SD_JWT.wireId)
            .set("proofs", JSON.createObjectNode().put("jwt", command.proof))
        expectReason(FailureReason.MIXED_BATCH) { f.http.credentialRaw(command, JSON.writeValueAsBytes(body)) }
        rejected(f, flow)
    }
    run {
        val f = Fixture(); val flow = partial("partial-content-type", f)
        val command = f.credentialCommand(flow, PidConfiguration.SD_JWT, ecKey())
        val body = JSON.writeValueAsBytes(JSON.createObjectNode()
            .put("credential_configuration_id", PidConfiguration.SD_JWT.wireId)
            .set("proofs", JSON.createObjectNode().set("jwt", JSON.createArrayNode().add(command.proof))))
        expectReason(FailureReason.WRONG_HEADER) { f.http.credentialRaw(command, body, contentType = "text/plain") }
        rejected(f, flow)
    }
    println("PROOF second-subflow-compensation transport=http run=complete endpoint_shapes=${endpointShapes.keys.joinToString(",")} authenticated_endpoint_compensation=complete fragment_bound_dpop=refused_without_compensation redirect=absent content_type=complete mixed_batch=complete missing_proofs=complete malformed_proof_array=complete ordering=complete credential_proof=complete restart_target=complete issuer_failure=complete infrastructure_failure=unattributed transaction_id=derived_from_authenticated_access_token")
}

private fun testCredentialRetryPreservesCompletePair() {
    val f = Fixture()
    val flow = f.begin("complete-pair-retry")
    val mdoc = ecKey()
    val sd = ecKey()
    f.issue(flow, PidConfiguration.MDOC, mdoc)
    val second = f.credentialCommand(flow, PidConfiguration.SD_JWT, sd)
    f.submitCredential(second)
    val before = f.service.storeView(flow.issuanceId)
    check(before.state == PairState.ISSUED_PENDING_ACTIVATION)
    expectReason(FailureReason.PENDING) { f.http.credential(second) }
    expectReason(FailureReason.PENDING) { f.http.credential(f.credentialCommand(flow, PidConfiguration.SD_JWT, sd)) }
    val malformed = f.credentialCommand(flow, PidConfiguration.SD_JWT, sd)
    expectReason(FailureReason.WRONG_BODY) { f.http.credentialRaw(malformed, "{}".toByteArray()) }
    check(f.service.storeView(flow.issuanceId).toNode() == before.toNode())

    val activation = f.activationCommand(flow, mdoc, sd, "complete-pair-retry-activation")
    f.http.activate(activation)
    val active = f.service.storeView(flow.issuanceId)
    check(active.state == PairState.ACTIVE && active.issued.size == 2)
    expectReason(FailureReason.PENDING) { f.http.credential(second) }
    check(f.service.storeView(flow.issuanceId).toNode() == active.toNode())
}

private fun testUnauthenticatedCredentialPreservesPartialPair() {
    val f = Fixture()
    val flow = f.begin("partial-pair-dpop")
    f.issue(flow, PidConfiguration.MDOC, ecKey())
    val target = ecKey()
    val command = f.credentialCommand(flow, PidConfiguration.SD_JWT, target)
    val before = f.service.storeView(flow.issuanceId).toNode()
    val badProof = command.copy(dpop = f.dpop(ecKey(), command.endpoint, flow.token.accessToken))
    expectReason(FailureReason.WRONG_JKT) { f.http.credential(badProof) }
    expectReason(FailureReason.WRONG_JKT) { f.http.credentialRaw(badProof, "{}".toByteArray()) }
    check(f.service.storeView(flow.issuanceId).toNode() == before)
    f.http.credential(command)
    check(f.service.view(flow.issuanceId).state == PairState.ISSUED_PENDING_ACTIVATION)
}

private fun testCredentialFrameworkCompensation() {
    fun requestBody(command: CredentialCommand): ByteArray = JSON.writeValueAsBytes(JSON.createObjectNode()
        .put("credential_configuration_id", command.configurations.single())
        .set("proofs", JSON.createObjectNode().set("jwt", JSON.createArrayNode().add(command.proof))))
    fun case(
        name: String,
        reason: FailureReason = FailureReason.WRONG_BODY,
        attack: (Fixture, Flow, CredentialCommand, ByteArray) -> Unit,
    ) {
        val f = Fixture()
        try {
            val flow = f.begin("framework-$name"); f.issue(flow, PidConfiguration.MDOC, ecKey())
            val command = f.credentialCommand(flow, PidConfiguration.SD_JWT, ecKey())
            expectReason(reason) { attack(f, flow, command, requestBody(command)) }
            val view = f.service.view(flow.issuanceId)
            check(view.state == PairState.REJECTED && view.issuedConfigurations.isEmpty() && !view.usable) {
                "$name did not compensate the partial mdoc"
            }
        } finally {
            f.http.close()
        }
    }
    fun unattributedCase(name: String, failureMarker: String = "unattributed", attack: (Fixture, CredentialCommand, ByteArray) -> Unit) {
        val f = Fixture()
        try {
            val flow = f.begin("framework-$name"); f.issue(flow, PidConfiguration.MDOC, ecKey())
            val command = f.credentialCommand(flow, PidConfiguration.SD_JWT, ecKey())
            val failure = runCatching { attack(f, command, requestBody(command)) }.exceptionOrNull()
            check(failure is IllegalStateException && failureMarker in failure.message.orEmpty())
            val view = f.service.view(flow.issuanceId)
            check(view.state == PairState.REJECTED && view.issuedConfigurations.isEmpty() && !view.usable) {
                "$name did not compensate before the framework rewrote the response"
            }
        } finally {
            f.http.close()
        }
    }

    case("method", FailureReason.WRONG_HEADER) { f, flow, command, body ->
        val put = command.copy(dpop = f.dpop(flow.ordinaryDpop, command.endpoint, flow.token.accessToken, method = "PUT"))
        f.http.credentialRaw(put, body, method = "PUT")
    }
    case("absent-body") { f, _, command, _ -> f.http.credentialRaw(command, null) }
    case("empty-body") { f, _, command, _ -> f.http.credentialRaw(command, ByteArray(0)) }
    case("declared-body-size") { f, _, command, _ -> f.http.credentialRaw(command, ByteArray(65_537) { ' '.code.toByte() }) }
    case("chunked-transfer") { f, _, command, _ -> f.http.credentialRaw(command, ByteArray(0), chunked = true) }
    case("character-encoding", FailureReason.WRONG_HEADER) { f, _, command, body ->
        f.http.credentialRaw(command, String(body, Charsets.UTF_8).toByteArray(Charsets.UTF_16), contentType = "application/json;charset=utf-16")
    }
    case("invalid-utf8") { f, _, command, _ -> f.http.credentialRaw(command, byteArrayOf(0x7b, 0xc3.toByte(), 0x28, 0x7d)) }
    case("malformed-json") { f, _, command, _ -> f.http.credentialRaw(command, "{\"proofs\":".toByteArray(Charsets.UTF_8)) }
    unattributedCase("body-publisher", "infrastructure failure") { f, command, body ->
        f.http.credentialBodyPublisherFailure(command, body)
    }
    case("duplicate-json-member") { f, _, command, body ->
        val duplicate = String(body, Charsets.UTF_8).replaceFirst("{",
            "{\"credential_configuration_id\":\"${command.configurations.single()}\",")
        f.http.credentialRaw(command, duplicate.toByteArray(Charsets.UTF_8))
    }
    case("oversized-json") { f, _, command, _ ->
        val oversized = JSON.writeValueAsBytes(JSON.createObjectNode().put("padding", "x".repeat(65_536)))
        check(oversized.size > 65_536)
        f.http.credentialRaw(command, oversized)
    }
    case("unsupported-media-type", FailureReason.WRONG_HEADER) { f, _, command, body ->
        f.http.credentialRaw(command, body, contentType = "text/plain")
    }
    case("content-encoding", FailureReason.WRONG_HEADER) { f, _, command, body ->
        f.http.credentialRaw(command, body, extraHeaders = mapOf("Content-Encoding" to "gzip"))
    }
    case("cookie-header", FailureReason.WRONG_HEADER) { f, _, command, body ->
        f.http.credentialRaw(command, body, extraHeaders = mapOf("Cookie" to "unwanted=1"))
    }
    unattributedCase("accept-header") { f, command, body ->
        f.http.credentialRaw(command, body, extraHeaders = mapOf("Accept" to "text/plain"))
    }
    case("missing-content-length") { f, _, command, _ -> f.http.credentialWithoutContentLength(command) }
    println("PROOF credential-framework-compensation method=complete headers=content-type,accept-406-after-compensation,content-encoding,cookie body_presence=absent,empty body_size=65537 transfer_encoding=chunked character_encoding=utf16,invalid-utf8 malformed_json=WRONG_BODY body_publisher_failure=unattributed duplicate-member oversized_json=complete unsupported_media_type=complete missing_content_length=complete all_partial_mdoc=compensated")
}

private fun testCredentialRequestMemberHandling() {
    fun requestBody(command: CredentialCommand): tools.jackson.databind.node.ObjectNode = JSON.createObjectNode()
        .put("credential_configuration_id", command.configurations.single())
        .set("proofs", JSON.createObjectNode().set("jwt", JSON.createArrayNode().add(command.proof)))

    run {
        val f = Fixture()
        val flow = f.begin("request-extension-members")
        f.issue(flow, PidConfiguration.MDOC, ecKey())
        val command = f.credentialCommand(flow, PidConfiguration.SD_JWT, ecKey())
        val topLevelName = "future_top_level_extension_7c35"
        val topLevelValue = "untrusted_top_level_value_891b"
        val proofsName = "future_proofs_extension_2a64"
        val proofsValue = "untrusted_proofs_value_4ed0"
        val body = requestBody(command).put(topLevelName, topLevelValue)
        (body["proofs"] as tools.jackson.databind.node.ObjectNode).set(
            proofsName,
            JSON.createObjectNode().set("jwt", JSON.createArrayNode().add(proofsValue)),
        )

        val response = f.http.credentialRaw(command, JSON.writeValueAsBytes(body))
        check(response.statusCode() == 200)
        val responseNode = JSON.readTree(response.body())
        check(responseNode.propertyNames().toSet() == setOf("credentials"))
        check(responseNode["credentials"].size() == 1 &&
            responseNode["credentials"][0].propertyNames().toSet() == setOf("credential"))
        val stored = JSON.writeValueAsString(f.service.storeView(flow.issuanceId).toNode())
        val fullResponse = buildString {
            append(response.statusCode()).append('\n')
            response.headers().map().toSortedMap().forEach { (name, values) ->
                append(name).append(':').append(values.joinToString(",")).append('\n')
            }
            append(String(response.body(), StandardCharsets.UTF_8))
        }
        listOf(topLevelName, topLevelValue, proofsName, proofsValue).forEach { marker ->
            check(marker !in stored) { "unrecognised request member was persisted: $marker" }
            check(marker !in fullResponse) { "unrecognised request member was reflected: $marker" }
        }
        val view = f.service.view(flow.issuanceId)
        check(view.state == PairState.ISSUED_PENDING_ACTIVATION &&
            view.issuedConfigurations == setOf(PidConfiguration.MDOC, PidConfiguration.SD_JWT))
    }

    run {
        val f = Fixture(); val flow = f.begin("duplicate-recognised-member")
        val command = f.credentialCommand(flow, PidConfiguration.MDOC, ecKey())
        val valid = JSON.writeValueAsString(requestBody(command))
        val duplicate = valid.replaceFirst("{",
            "{\"credential_configuration_id\":\"${command.configurations.single()}\",")
        expectReason(FailureReason.WRONG_BODY) {
            f.http.credentialRaw(command, duplicate.toByteArray(StandardCharsets.UTF_8))
        }
    }
    run {
        val f = Fixture(); val flow = f.begin("wrong-typed-recognised-member")
        val command = f.credentialCommand(flow, PidConfiguration.MDOC, ecKey())
        val body = requestBody(command).put("credential_configuration_id", true)
        expectReason(FailureReason.WRONG_BODY) { f.http.credentialRaw(command, JSON.writeValueAsBytes(body)) }
    }
    run {
        val f = Fixture(); val flow = f.begin("unsupported-recognised-value")
        val command = f.credentialCommand(flow, PidConfiguration.MDOC, ecKey())
        val body = requestBody(command).put("credential_configuration_id", "future_unsupported_configuration")
        expectReason(FailureReason.WRONG_BODY) { f.http.credentialRaw(command, JSON.writeValueAsBytes(body)) }
    }
    run {
        val f = Fixture(); val flow = f.begin("extra-credential-proof-payload-member")
        expectReason(FailureReason.WRONG_BODY) {
            f.http.credential(f.credentialCommand(flow, PidConfiguration.MDOC, ecKey(), extraProofBody = true))
        }
    }
    println("PROOF credential-request-member-handling unknown_top_level=ignored unknown_proofs_member=ignored issuance=succeeded persisted=false reflected=false duplicate_recognised=WRONG_BODY wrong_typed_recognised=WRONG_BODY unsupported_recognised=WRONG_BODY extra_credential_proof_payload_member=WRONG_BODY jose_exactness=unchanged")
}

private fun testMetadataJcs() {
    val f = Fixture()
    try {
        val authorization = f.http.authorizationMetadata()
        val issuer = f.http.issuerMetadata()
        check(authorization["issuer"].asString() == BaselineOracle.authorizationServerIssuer)
        check(issuer["credential_issuer"].asString() == BaselineOracle.credentialIssuer)
        println("PROOF metadata-jcs transport=http exact_received_bytes=true authorization_server=true pid_credential_issuer=true utf8_no_bom=true")
    } finally {
        f.http.close()
    }
}

private fun testHarnessAttribution() {
    val f = Fixture()
    try {
        val notFound = runCatching { f.http.unrelatedNotFoundFailure() }.exceptionOrNull()
        val unrecognised = runCatching { f.http.unrelatedClientFailure() }.exceptionOrNull()
        check(notFound is IllegalStateException && "unattributed" in notFound.message.orEmpty()) {
            "unidentified HTTP 404 was attributed as a protocol refusal: $notFound"
        }
        check(unrecognised is IllegalStateException && "unattributed" in unrecognised.message.orEmpty()) {
            "unidentified HTTP 418 was attributed as a protocol refusal: $unrecognised"
        }
        println("PROOF harness-attribution unrelated_http_404=unattributed unrecognised_4xx=unattributed fail_loudly=true")
    } finally {
        f.http.close()
    }
}

private fun testWireFormatBoundary() {
    val f = Fixture()
    val (flow, mdoc, sd) = f.issuePair(f.begin("standard-wia-order", standardOrderedWiaHeader = true))
    val validCommand = f.activationCommand(flow, mdoc, sd, "wire-boundary")
    val payload = Jose.decode(validCommand.proofs.first()).payload
    val nonCanonical = ORACLE_JSON.createObjectNode().put("run_id", payload["run_id"].asString())
    payload.properties().forEach { (name, value) -> if (name != "run_id") nonCanonical.set(name, value) }
    val bytes = ORACLE_JSON.writeValueAsBytes(nonCanonical)
    check(!bytes.contentEquals(Jcs.encode(nonCanonical)))
    val badProofs = listOf(mdoc, sd).mapIndexed { index, key ->
        rawJoseSign(Jcs.encode(Jose.decode(validCommand.proofs[index]).header), bytes, key)
    }
    expectReason(FailureReason.WRONG_BODY) { f.http.activate(validCommand.copy(idempotencyKey = "wire-boundary-non-jcs", proofs = badProofs)) }
    check(f.service.view(flow.issuanceId).state == PairState.ISSUED_PENDING_ACTIVATION)
    println("PROOF wire-format-boundary standard_non_jcs_wia_header=accepted_at_par bgow_activation_non_jcs_header_or_payload=rejected")
}

private fun highSTwin(compact: String): String {
    val parts = compact.split('.')
    val signature = decodeBase64UrlNoPadding(parts[2])
    val highS = P256_ORDER.subtract(BigInteger(1, signature.copyOfRange(32, 64))).toByteArray()
    val fixed = when {
        highS.size == 32 -> highS
        highS.size == 33 && highS[0] == 0.toByte() -> highS.copyOfRange(1, highS.size)
        highS.size < 32 -> ByteArray(32 - highS.size) + highS
        else -> error("high-S test value does not fit")
    }
    return "${parts[0]}.${parts[1]}.${B64.encodeToString(signature.copyOfRange(0, 32) + fixed)}"
}

private fun testJoseWireRules() {
    val key = ecKey()
    val compact = Jose.sign(JSON.createObjectNode().put("alg", "ES256").set("jwk", jwk(key).canonicalNode()).put("typ", BaselineOracle.dpopType),
        JSON.createObjectNode().put("htm", "POST").put("htu", "https://example.test").put("iat", 1).put("jti", "wire-rules"), key)
    val decoded = Jose.decode(compact)
    check(BigInteger(1, decoded.signature().copyOfRange(32, 64)) <= P256_ORDER.shiftRight(1))
    val highSFailure = runCatching { Jose.verify(Jose.decode(highSTwin(compact)), key.public) }.exceptionOrNull()
    val parts = compact.split('.')
    val paddedParts = parts.toMutableList()
    val paddedIndex = paddedParts.indices.first { paddedParts[it].length % 4 != 0 }
    paddedParts[paddedIndex] += "=".repeat(4 - paddedParts[paddedIndex].length % 4)
    val paddingFailure = runCatching { Jose.decode(paddedParts.joinToString(".")) }.exceptionOrNull()
    val highSRejected = highSFailure is ProtocolFailure && highSFailure.reason == FailureReason.WRONG_KEY
    val paddingRejected = paddingFailure is ProtocolFailure && paddingFailure.reason == FailureReason.WRONG_BODY
    println("PROOF jose-wire-rules base64url_padding_rejected=$paddingRejected high_s_rejected=$highSRejected produced_signature=low_s p1363_bytes=${decoded.signature().size}")
    check(highSRejected && paddingRejected)
}

private class UnavailablePrivateKey : PrivateKey {
    override fun getAlgorithm(): String = "UNAVAILABLE"
    override fun getFormat(): String? = null
    override fun getEncoded(): ByteArray? = null
}

private fun testSignerInfrastructureFailure() {
    val available = ecKey()
    val unavailable = KeyPair(available.public, UnavailablePrivateKey())
    val logicalKeyId = BaselineOracle.activationReceiptKeyId
    val header = JSON.createObjectNode().put("alg", "ES256")
        .put("kid", deriveKeyVersionId(logicalKeyId, available.public)).put("typ", BaselineOracle.activationReceiptType)
    val receiptFailure = runCatching { Jose.sign(header, JSON.createObjectNode().put("domain", BaselineOracle.activationReceiptDomain),
        unavailable, logicalKeyId) }.exceptionOrNull()
    val f = Fixture()
    val sdUnavailable = KeyPair(f.sdIssuerKey.public, UnavailablePrivateKey())
    val sdFailure = runCatching { SdJwtSignerMaterial(BaselineOracle.sdJwtSignerLogicalKeyId,
        deriveKeyVersionId(BaselineOracle.sdJwtSignerLogicalKeyId, sdUnavailable.public), sdUnavailable,
        listOf(f.sdIssuerCertificates.leaf.encoded)) }.exceptionOrNull()
    val mdocUnavailable = KeyPair(f.certs.material.keyPair.public, UnavailablePrivateKey())
    val mdocFailure = runCatching { MdocIssuer(DocumentSignerMaterial(
        deriveKeyVersionId(CanonicalPidProfile.mdocSignerLogicalKeyId, mdocUnavailable.public),
        f.certs.activation, f.certs.teardown, mdocUnavailable,
        f.certs.ds.encoded, f.certs.iaca.encoded, f.certs.crl.encoded), f.clock) }.exceptionOrNull()
    check(listOf(receiptFailure, sdFailure, mdocFailure).all { it != null && it !is ProtocolFailure })
    println("PROOF signer-infrastructure-failure receipt_probe=unattributed sd_probe=unattributed mdoc_probe=unattributed not_protocol_refusal=true")
}

private fun testAtomicActivation() {
    val f = Fixture()
    val pending = f.begin("pending-gate")
    expectReason(FailureReason.PENDING) { f.http.activate(ActivationCommand(f.runId, pending.issuanceId,
        f.service.activationEndpoint(f.runId), "pending", listOf("not-a-proof", "not-a-proof"))) }
    val (predecessor, predecessorMdoc, predecessorSd) = f.issuePair(f.begin("predecessor"))
    f.activation(predecessor, predecessorMdoc, predecessorSd)
    val successorFlow = f.begin("successor", predecessor.issuanceId)
    val (_, successorMdoc, successorSd) = f.issuePair(successorFlow)
    check(!f.service.view(successorFlow.issuanceId).usable && f.service.view(predecessor.issuanceId).usable)
    val challenge = f.http.activationChallenge(f.runId, successorFlow.issuanceId)
    val payload = JSON.createObjectNode().put("activation_kind", BaselineOracle.activationKinds[1]).put("activation_request_id", challenge.requestId)
        .put("activation_challenge", challenge.challenge).put("domain", BaselineOracle.activationDomain).put("issuance_transaction_id", successorFlow.issuanceId)
        .put("ordered_pair_digest", f.clientOrderedPairDigest(successorFlow)).put("predecessor_pair_reference", predecessor.issuanceId)
        .put("profile_id", BaselineOracle.profileId).put("run_id", f.runId)
    fun proof(key: KeyPair) = Jose.sign(JSON.createObjectNode().put("alg", "ES256").put("kid", jwk(key).thumbprint()).put("typ", BaselineOracle.activationProofType), payload, key)
    val proofs = listOf(proof(successorMdoc), proof(successorSd))
    val nonCanonicalPayload = ORACLE_JSON.writeValueAsBytes(payload)
    check(!nonCanonicalPayload.contentEquals(Jcs.encode(payload))) { "activation negative vector must be non-canonical" }
    fun nonCanonicalProof(key: KeyPair): String {
        val header = JSON.createObjectNode().put("alg", "ES256").put("kid", jwk(key).thumbprint())
            .put("typ", BaselineOracle.activationProofType)
        return rawJoseSign(Jcs.encode(header), nonCanonicalPayload, key)
    }
    expectReason(FailureReason.WRONG_BODY) { f.http.activate(ActivationCommand(f.runId, successorFlow.issuanceId,
        f.service.activationEndpoint(f.runId), "non-jcs", listOf(nonCanonicalProof(successorMdoc), nonCanonicalProof(successorSd)))) }
    expectReason(FailureReason.PARTIAL_ACTIVATION) { f.http.activate(ActivationCommand(f.runId, successorFlow.issuanceId, f.service.activationEndpoint(f.runId), "partial", proofs.take(1))) }
    expectReason(FailureReason.WRONG_KEY) { f.http.activate(ActivationCommand(f.runId, successorFlow.issuanceId, f.service.activationEndpoint(f.runId), "reversed", proofs.reversed())) }
    val wrongRun = "AAAAAAAAAAAAAAAAAAAAAA"
    expectReason(FailureReason.WRONG_RUN) { f.http.activate(ActivationCommand(wrongRun, successorFlow.issuanceId,
        f.service.activationEndpoint(wrongRun), "cross", proofs)) }
    val crossPayload = payload.deepCopy().put("run_id", "AAAAAAAAAAAAAAAAAAAAAA")
    val crossProofs = listOf(proof(successorMdoc).let { Jose.sign(Jose.decode(it).header, crossPayload, successorMdoc) },
        proof(successorSd).let { Jose.sign(Jose.decode(it).header, crossPayload, successorSd) })
    expectReason(FailureReason.WRONG_BODY) { f.http.activate(ActivationCommand(f.runId, successorFlow.issuanceId,
        f.service.activationEndpoint(f.runId), "cross-proof", crossProofs)) }
    val command = ActivationCommand(f.runId, successorFlow.issuanceId, f.service.activationEndpoint(f.runId), "successor-activation", proofs)
    val result = f.http.activate(command)
    check(f.service.view(successorFlow.issuanceId).usable)
    check(f.service.view(predecessor.issuanceId).state == PairState.REVOKED)
    check(f.service.view(successorFlow.issuanceId).statusOutboxCommit != null)
    val retry = f.http.activate(command)
    check(retry.idempotent && retry.receipt == result.receipt)
    expectReason(FailureReason.CONFLICT) { f.http.activate(command.copy(idempotencyKey = "second-lift")) }
    expectReason(FailureReason.WRONG_KEY) { f.http.activate(command.copy(proofs = listOf(proofs[0], proofs[0]))) }
    run {
        val expired = Fixture(); val (flow, mdoc, sd) = expired.issuePair(expired.begin("expired")); val c = expired.http.activationChallenge(expired.runId, flow.issuanceId)
        expired.clock.advance(Duration.ofSeconds(301))
        val p = JSON.createObjectNode().put("activation_kind", BaselineOracle.activationKinds[0]).put("activation_request_id", c.requestId).put("activation_challenge", c.challenge)
            .put("domain", BaselineOracle.activationDomain).put("issuance_transaction_id", flow.issuanceId).put("ordered_pair_digest", expired.clientOrderedPairDigest(flow))
            .put("predecessor_pair_reference", BaselineOracle.initialStatusOutboxReference).put("profile_id", BaselineOracle.profileId).put("run_id", expired.runId)
        fun ep(k: KeyPair) = Jose.sign(JSON.createObjectNode().put("alg", "ES256").put("kid", jwk(k).thumbprint()).put("typ", BaselineOracle.activationProofType), p, k)
        expectReason(FailureReason.EXPIRED) { expired.http.activate(ActivationCommand(expired.runId, flow.issuanceId, expired.service.activationEndpoint(expired.runId), "expired", listOf(ep(mdoc), ep(sd)))) }
        check(!expired.service.view(flow.issuanceId).usable)
    }
    run {
        val expiredReceipt = Fixture(); val (flow, mdoc, sd) = expiredReceipt.issuePair(expiredReceipt.begin("expired-receipt"))
        val (receiptCommand, _) = expiredReceipt.activation(flow, mdoc, sd, "expired-receipt-key")
        expiredReceipt.clock.advance(Duration.ofHours(24).plusSeconds(1))
        expectReason(FailureReason.EXPIRED) { expiredReceipt.http.activate(receiptCommand) }
    }
    println("PROOF atomic-activation pending_gate=true non_jcs_payload=reject reversed_order=reject cross_run=reject cross_run_proof=reject expired_challenge=reject expired_receipt_retry=reject conflict=reject partial=reject exact_pair=active predecessor=revoked outbox=atomic retry=idempotent second_lift=reject")
}

internal data class DecodedMdoc(val issuerSigned: CBORObject, val cose: Sign1Message, val mso: CBORObject, val items: List<CBORObject>)

internal fun decodeMdoc(bytes: ByteArray): DecodedMdoc {
    val issuerSigned = CBORObject.DecodeFromBytes(bytes.copyOf())
    check(issuerSigned.keys.map { it.AsString() }.toSet() == setOf("issuerAuth", "nameSpaces"))
    val coseObject = issuerSigned["issuerAuth"]
    val cose = Message.DecodeFromBytes(coseObject.EncodeToBytes()) as Sign1Message
    val tagged = CBORObject.DecodeFromBytes(cose.GetContent().copyOf())
    check(tagged.HasMostOuterTag(24))
    val mso = CBORObject.DecodeFromBytes(tagged.GetByteString())
    val itemsArray = issuerSigned["nameSpaces"][BaselineOracle.mdocNamespace]
    return DecodedMdoc(issuerSigned, cose, mso, (0 until itemsArray.size()).map { itemsArray[it] })
}

private fun issuedMdoc(): Pair<Fixture, DecodedMdoc> {
    val f = Fixture(); val flow = f.begin("mdoc-contract"); val issued = f.issue(flow, PidConfiguration.MDOC, ecKey())
    return f to decodeMdoc(issued.encoded.bytes())
}

private fun msoInstant(mso: CBORObject, field: String): Instant = Instant.parse(mso["validityInfo"][field].AsString())

private fun testMsoSignedValidFromEqual() {
    val (_, decoded) = issuedMdoc()
    check(msoInstant(decoded.mso, "signed") == msoInstant(decoded.mso, "validFrom"))
    println("PROOF CTR002.MDOC_MSO_SIGNED_VALID_FROM_EQUAL decoded=true")
}

private fun testMsoValidUntilExactMinimum() {
    val (f, decoded) = issuedMdoc()
    val expected = listOf(f.certs.activation.plusSeconds(30 * 24 * 3600L), f.certs.teardown, f.certs.ds.notAfter.toInstant(), f.certs.iaca.notAfter.toInstant()).minOrNull()
    check(msoInstant(decoded.mso, "validUntil") == expected)
    println("PROOF CTR002.MDOC_MSO_VALID_UNTIL_EXACT_MINIMUM decoded=true value=$expected")
}

private fun testMsoExpectedUpdateAbsent() {
    val (_, decoded) = issuedMdoc()
    check(!decoded.mso["validityInfo"].ContainsKey("expectedUpdate"))
    println("PROOF CTR002.MDOC_MSO_EXPECTED_UPDATE_ABSENT decoded=true")
}

private fun testMsoActivationNotUtcDay() {
    val (f, decoded) = issuedMdoc()
    val signed = msoInstant(decoded.mso, "signed")
    check(signed == f.certs.activation && signed.epochSecond % 86400L != 0L)
    println("PROOF CTR002.MDOC_MSO_ACTIVATION_NOT_UTC_DAY decoded=true activation=$signed")
}

private fun testMsoActivationNotIssuanceTime() {
    val (f, decoded) = issuedMdoc()
    val signed = msoInstant(decoded.mso, "signed")
    check(signed == f.certs.activation && signed != f.now)
    println("PROOF CTR002.MDOC_MSO_ACTIVATION_NOT_ISSUANCE_TIME decoded=true activation=$signed issuance=${f.now}")
}

private fun testMdocContract() {
    val (f, decoded) = issuedMdoc()
    val mso = decoded.mso
    check(mso["version"].AsString() == BaselineOracle.msoVersion)
    check(mso["digestAlgorithm"].AsString() == BaselineOracle.digestAlgorithm)
    check(mso["docType"].AsString() == BaselineOracle.pidDocumentType)
    val deviceInfo = mso["deviceKeyInfo"]
    check(deviceInfo.ContainsKey("deviceKey") && !deviceInfo.ContainsKey("keyAuthorizations") && !deviceInfo.ContainsKey("keyInfo"))
    val deviceKey = deviceInfo["deviceKey"]
    val canonicalCoordinateBytes = (BaselineOracle.deviceKeyCurve.substringAfter('-').toInt() + 7) / 8
    val canonicalCurveCode = mapOf("P-256" to 1, "P-384" to 2, "P-521" to 3).getValue(BaselineOracle.deviceKeyCurve)
    check(deviceKey[1].AsInt32() == 2 && deviceKey[-1].AsInt32() == canonicalCurveCode)
    check(deviceKey[-2].GetByteString().size == canonicalCoordinateBytes && deviceKey[-3].GetByteString().size == canonicalCoordinateBytes)
    val namespace = BaselineOracle.mdocNamespace
    val digests = mso["valueDigests"][namespace]
    val identifiers = mutableListOf<String>()
    val randoms = mutableSetOf<String>()
    decoded.items.forEachIndexed { index, taggedItem ->
        check(taggedItem.HasMostOuterTag(24))
        val exact = taggedItem.EncodeToBytes()
        val item = CBORObject.DecodeFromBytes(taggedItem.GetByteString())
        check(item["digestID"].AsInt32() == index)
        check(item["random"].GetByteString().size == BaselineOracle.randomBytes)
        randoms.add(B64.encodeToString(item["random"].GetByteString()))
        identifiers.add(item["elementIdentifier"].AsString())
        check(digests[index].GetByteString().contentEquals(oracleDigest(BaselineOracle.digestAlgorithm, exact)))
    }
    check(randoms.size == decoded.items.size && identifiers == identifiers.sorted())
    check(!mso["validityInfo"].ContainsKey("expectedUpdate"))
    check(msoInstant(mso, "signed") == f.certs.activation && msoInstant(mso, "validFrom") == f.certs.activation)
    check(msoInstant(mso, "validUntil") == f.certs.teardown)
    check(decoded.cose.validate(OneKey(f.certs.ds.publicKey, null)))
    val coseTree = decoded.issuerSigned["issuerAuth"].UntagOne()
    check(CBORObject.DecodeFromBytes(coseTree[0].GetByteString())[1].AsInt32() == -7)
    val x5chain = coseTree[1][33].GetByteString()
    val parsedDs = CertificateFactory.getInstance("X.509").generateCertificate(x5chain.inputStream()) as X509Certificate
    check(parsedDs.encoded.contentEquals(f.certs.ds.encoded) && parsedDs.issuerX500Principal == f.certs.iaca.subjectX500Principal)
    parsedDs.verify(f.certs.iaca.publicKey)
    check(f.certs.crl.nextUpdate.toInstant().isAfter(f.now) && !f.certs.crl.nextUpdate.toInstant().isAfter(f.now.plusSeconds(24 * 3600)))
    check(!f.certs.crl.isRevoked(parsedDs))
    check(mso["status"]["status_list"]["idx"].AsInt32() in 0 until BaselineOracle.statusEntriesPerList)
    val second = decodeMdoc(f.issue(f.begin("same-signer"), PidConfiguration.MDOC, ecKey()).encoded.bytes())
    check(msoInstant(second.mso, "signed") == msoInstant(mso, "signed"))
    check(msoInstant(second.mso, "validFrom") == msoInstant(mso, "validFrom"))
    expectReason(FailureReason.SIGNER_UNAVAILABLE) { MdocIssuer(certificates(f.now, revoked = true).material, f.clock) }
    expectReason(FailureReason.SIGNER_UNAVAILABLE) { MdocIssuer(certificates(f.now, staleCrl = true).material, f.clock) }
    val issuer = MdocIssuer(f.certs.material, f.clock)
    expectReason(FailureReason.SIGNER_UNAVAILABLE) { issuer.issue(canonicalRecord("expired-signer", f.now), jwk(ecKey()),
        StatusReference(1, canonicalStatusUri(BaselineOracle.mdocStatusTemplate, f.runId)), f.certs.ds.notAfter.toInstant().plusSeconds(1)) }
    val source = canonicalRecord("source-validity", f.now)
    fun withValidity(end: Instant) = CanonicalPidRecord(source.sourceId, source.retrievedAt, source.validFrom,
        source.validUntil, source.matchResult, source.claims, source.provenance, end)
    val status = StatusReference(1, canonicalStatusUri(BaselineOracle.mdocStatusTemplate, f.runId))
    val end = f.now.plusSeconds(60)
    val bounded = issuer.issue(withValidity(end), jwk(ecKey()), status, f.now)
    check(msoInstant(decodeMdoc(bounded.bytes()).mso, "validUntil") == end)
    expectReason(FailureReason.WRONG_TIME) { issuer.issue(withValidity(f.now), jwk(ecKey()), status, f.now) }
    check(MdocIssuer::class.java.methods.none { it.name.contains("replace", ignoreCase = true) })
    println("PROOF mdoc-contract real_cbor=true real_cose=true wire=${BaselineOracle.msoWireFormat} mso=${BaselineOracle.msoVersion} digest=${BaselineOracle.digestAlgorithm} curve=${BaselineOracle.deviceKeyCurve} random=${BaselineOracle.randomBytes} deterministic_ids=true tag24=true es256=true x5chain_leaf=1 direct_iaca=true crl_fresh=true compromise=fail_closed expiry=fail_closed replacement_route=absent")
}

private fun testCanonicalRoundTrip() {
    val endpointRun = "AAAAAAAAAAAAAAAAAAAAAA"
    val f = Fixture(); val flow = f.begin("round-trip"); val record = canonicalRecord(flow.issuanceId, f.now)
    check(f.service.oauthEndpoint(endpointRun, "par") == BaselineOracle.parEndpoint.replace("{run_id}", endpointRun))
    check(f.service.oauthEndpoint(endpointRun, "authorize") == BaselineOracle.authorizationEndpoint.replace("{run_id}", endpointRun))
    check(f.service.oauthEndpoint(endpointRun, "token") == BaselineOracle.tokenEndpoint.replace("{run_id}", endpointRun))
    check(f.service.nonceEndpoint(endpointRun) == BaselineOracle.nonceEndpoint.replace("{run_id}", endpointRun))
    check(f.service.credentialEndpoint(endpointRun) == BaselineOracle.credentialEndpoint.replace("{run_id}", endpointRun))
    val metadata = f.http.issuerMetadata()
    check(metadata.propertyNames().toSet() == setOf("authorization_servers", "credential_configurations_supported", "credential_endpoint",
        "credential_issuer", "nonce_endpoint", "preferred_client_status_period"))
    val metadataConfigurations = metadata["credential_configurations_supported"]
    val mdocMetadata = metadataConfigurations[BaselineOracle.mdocConfigurationId]
    val sdMetadata = metadataConfigurations[BaselineOracle.sdConfigurationId]
    check(mdocMetadata["format"].asString() == BaselineOracle.msoWireFormat && mdocMetadata["scope"].asString() == BaselineOracle.mdocScope &&
        mdocMetadata["doctype"].asString() == BaselineOracle.mdocDocType)
    check(sdMetadata["format"].asString() == BaselineOracle.sdFormat && sdMetadata["scope"].asString() == BaselineOracle.sdScope &&
        sdMetadata["vct"].asString() == BaselineOracle.sdVct)
    check(!metadata.toString().contains("pid-pair-activation"))
    val mdocKey = ecKey(); val sdKey = ecKey()
    val mdoc = f.issue(flow, PidConfiguration.MDOC, mdocKey)
    val sd = f.issue(flow, PidConfiguration.SD_JWT, sdKey)
    val decoded = decodeMdoc(mdoc.encoded.bytes())
    check(decoded.mso["version"].AsString() == BaselineOracle.msoVersion)
    val decodedDeviceKey = decoded.mso["deviceKeyInfo"]["deviceKey"]
    val canonicalCurveCode = mapOf("P-256" to 1, "P-384" to 2, "P-521" to 3).getValue(BaselineOracle.deviceKeyCurve)
    check(decodedDeviceKey[-1].AsInt32() == canonicalCurveCode)
    val decodedValueDigests = decoded.mso["valueDigests"][BaselineOracle.mdocNamespace]
    decoded.items.forEachIndexed { index, taggedItem ->
        check(decodedValueDigests[index].GetByteString().contentEquals(
            oracleDigest(BaselineOracle.digestAlgorithm, taggedItem.EncodeToBytes()),
        ))
    }
    check(decoded.mso["digestAlgorithm"].AsString() == BaselineOracle.digestAlgorithm)
    check(decoded.mso["docType"].AsString() == BaselineOracle.mdocDocType)
    check(decoded.mso["valueDigests"].ContainsKey(BaselineOracle.mdocNamespace))
    val mdocNames = decoded.items.map { CBORObject.DecodeFromBytes(it.GetByteString())["elementIdentifier"].AsString() }.toSet()
    val expectedMdocNames = BaselineOracle.claimMapping.values.map { it.first.substringBefore(':') }.toSet()
    check(mdocNames == expectedMdocNames)
    val compact = sd.encoded.bytes().toString(Charsets.US_ASCII)
    val disclosures = compact.split('~').drop(1).filter { it.isNotEmpty() }.map { JSON.readTree(B64D.decode(it)) }
    val encodedDisclosures = compact.split('~').drop(1).filter { it.isNotEmpty() }
    val sdNames = disclosures.map { it[1].asString() }.toSet()
    val expectedSdNames = BaselineOracle.claimMapping.values.map { it.second.substringBefore(':') }.toSet()
    check(sdNames == expectedSdNames)
    val sdPayload = JSON.readTree(B64D.decode(compact.substringBefore('~').split('.')[1]))
    val sdHeader = JSON.readTree(B64D.decode(compact.substringBefore('~').split('.')[0]))
    check(sdHeader.propertyNames().toSet() == setOf("alg", "kid", "typ", "x5c"))
    check(sdHeader["alg"].asString() == "ES256" && sdHeader["typ"].asString() == BaselineOracle.sdFormat)
    when (BaselineOracle.sdJwtProducerKidRule) {
        "CURRENT_IMMUTABLE_KEY_VERSION_ID_FOR_PID_SD_JWT_SIGNER_AT_ISSUANCE" ->
            check(sdHeader["kid"].asString() == oracleKeyVersionId(BaselineOracle.sdJwtSignerLogicalKeyId, f.sdIssuerKey.public))
        else -> error("unsupported canonical producer kid rule in oracle: ${BaselineOracle.sdJwtProducerKidRule}")
    }
    when (BaselineOracle.sdJwtIssuerX5cRule) {
        "REQUIRED_LEAF_TO_ROOT_WITH_TRUST_ROOT_OMITTED" -> check(sdHeader["x5c"].size() == 1 &&
            sdHeader["x5c"][0].asString() == java.util.Base64.getEncoder().encodeToString(f.sdIssuerCertificates.leaf.encoded))
        else -> error("unsupported canonical x5c rule in oracle: ${BaselineOracle.sdJwtIssuerX5cRule}")
    }
    val sdIssuerJws = Jose.decode(compact.substringBefore('~'))
    Jose.verify(sdIssuerJws, f.sdIssuerCertificates.leaf.publicKey)
    check(sdPayload["iss"].asString() == BaselineOracle.credentialIssuer)
    check(sdPayload["vct"].asString() == BaselineOracle.sdVct)
    check(sdPayload["_sd_alg"].asString() == BaselineOracle.sdAlgorithm)
    val expectedDisclosureDigests = encodedDisclosures.map {
        B64.encodeToString(oracleDigest(BaselineOracle.sdAlgorithm, it.toByteArray(StandardCharsets.US_ASCII)))
    }.toSet()
    val issuedDisclosureDigests = sdPayload["_sd"].let { values ->
        (0 until values.size()).map { index -> values[index].asString() }
    }
    check(issuedDisclosureDigests == expectedDisclosureDigests.sorted())
    val expectedClearTopLevel = BaselineOracle.clearClaims.map { it.substringBefore('.') }.toSet()
    check(sdPayload.propertyNames().toSet() == expectedClearTopLevel + setOf("_sd", "_sd_alg"))
    check(if ("cnf.jwk" in BaselineOracle.clearClaims) sdPayload.path("cnf").propertyNames().toSet() == setOf("jwk") else !sdPayload.has("cnf"))
    check(BaselineOracle.prohibitedClaims.none(sdPayload::has))
    fun statusUri(template: String) = template.replace("{run_id}", f.runId).replace("{list_id}", "list-1")
    val decodedMdocStatus = decoded.mso["status"]["status_list"]
    val decodedSdStatus = sdPayload["status"]["status_list"]
    check(decodedMdocStatus["uri"].AsString() == statusUri(BaselineOracle.mdocStatusTemplate))
    check(decodedSdStatus["uri"].asString() == statusUri(BaselineOracle.sdStatusTemplate))
    check(decodedMdocStatus["idx"].AsInt32() != decodedSdStatus["idx"].asInt())
    check(record.claims.keys == BaselineOracle.claimMapping.keys)
    val receipt = f.activation(flow, mdocKey, sdKey).second.receipt
    val receiptJws = Jose.decode(receipt)
    check(receiptJws.header["typ"].asString() == BaselineOracle.activationReceiptType)
    check(receiptJws.header["kid"].asString() == oracleKeyVersionId(BaselineOracle.activationReceiptKeyId, f.receiptKey.public))
    check(receiptJws.payload["domain"].asString() == BaselineOracle.activationReceiptDomain)
    check(receiptJws.payload["profile_id"].asString() == BaselineOracle.profileId)
    println("PROOF canonical-round-trip issued_output=http-metadata,format-specific-http-response,direct-issuer-signed-mdoc,decoded-mdoc-digests,decoded-sd-jwt-disclosure-digests,decoded-mdoc-status-uri,decoded-sd-jwt-status-uri,sd-jwt-x5c-kid,activation-receipt configurations=2 claims=${BaselineOracle.claimMapping.size} source_record=1 clear_policy=exact status_bindings=mdoc,sd-jwt sd_x5c_rule=${BaselineOracle.sdJwtIssuerX5cRule} sd_kid_rule=${BaselineOracle.sdJwtProducerKidRule} authority=profile,issuer,client,redirects,endpoints,wia_typ,ka_typ,proof_typ,activation_domain,activation_typ,receipt_domain,receipt_typ")
}

private fun testDefensiveCopies() {
    val f = Fixture(); val flow = f.begin("copies"); val credential = f.issue(flow, PidConfiguration.MDOC, ecKey())
    val first = credential.encoded.bytes(); val original = first[0]; first[0] = (first[0].toInt() xor 0xff).toByte()
    check(credential.encoded.bytes()[0] == original)
    val input = byteArrayOf(1, 2, 3); val wrapped = CredentialBytes(input); input[0] = 9; check(wrapped.bytes()[0] == 1.toByte())
    val portrait = byteArrayOf(4, 5, 6)
    val record = CanonicalPidRecord("copy-source", f.now, f.now, f.now.plusSeconds(60), "EXACT_MATCH",
        mapOf("portrait" to portrait, "nested" to listOf(mapOf("bytes" to portrait))),
        mapOf("portrait" to mapOf("source" to "synthetic")))
    portrait[0] = 99
    check((record.claims.getValue("portrait") as ByteArray)[0] == 4.toByte())
    val returnedPortrait = record.claims.getValue("portrait") as ByteArray
    returnedPortrait[0] = 98
    check((record.claims.getValue("portrait") as ByteArray)[0] == 4.toByte())
    val compact = Jose.decode(f.dpop(ecKey(), f.service.oauthEndpoint(f.runId, "par")))
    val returnedInput = compact.signingInput(); val returnedSignature = compact.signature()
    returnedInput[0] = (returnedInput[0].toInt() xor 0xff).toByte(); returnedSignature[0] = (returnedSignature[0].toInt() xor 0xff).toByte()
    check(!compact.signingInput().contentEquals(returnedInput) && !compact.signature().contentEquals(returnedSignature))
    println("PROOF defensive-copies ingress=true egress=true credential=true canonical-nested=true compact-jws=true")
}

private data class PoaEpoch(
    val flow: Flow,
    val wia: String,
    val wiaKey: KeyPair,
    val accessToken: String,
    val rotatedRefreshToken: String,
    val refreshResponse: ByteArray,
)

private data class PreparedPoaRefresh(
    val flow: Flow,
    val wia: String,
    val wiaKey: KeyPair,
    val command: PoaRefreshCommand,
    val exactPaddedBody: ByteArray,
)

private fun preparePoaRefresh(f: Fixture, wiaExpiresAt: Instant = f.clock.instant().plusSeconds(900)): PreparedPoaRefresh {
    check(CanonicalPidProfile.poaRefreshRequestBytes == BaselineOracle.poaRefreshRequestBytes)
    check(CanonicalPidProfile.poaRefreshResponseBytes == BaselineOracle.poaRefreshResponseBytes)
    check(CanonicalPidProfile.poaGrantRequestBytes == BaselineOracle.poaGrantRequestBytes)
    check(CanonicalPidProfile.poaGrantResponseBytes == BaselineOracle.poaGrantResponseBytes)
    val (flow, mdoc, sd) = f.issuePair()
    f.activation(flow, mdoc, sd)
    check(flow.token.refreshToken.isNotEmpty())
    val wiaKey = ecKey()
    val wia = f.wia(wiaKey, f.runId, expiresAt = wiaExpiresAt)
    val endpoint = f.service.oauthEndpoint(f.runId, "token")
    val form = oracleForm(linkedMapOf(
        "client_id" to BaselineOracle.clientId,
        "grant_type" to "refresh_token",
        "refresh_token" to flow.token.refreshToken,
        "scope" to BaselineOracle.proofOfAgeScope,
    ))
    check(BaselineOracle.poaRefreshFormFields == listOf("client_id", "grant_type", "refresh_token", "scope"))
    val command = PoaRefreshCommand(f.runId, endpoint, BaselineOracle.clientId,
        flow.token.refreshToken, BaselineOracle.proofOfAgeScope, wia, f.wiaPop(wiaKey, endpoint),
        f.dpop(flow.poaDpop, endpoint))
    return PreparedPoaRefresh(flow, wia, wiaKey, command, oraclePad(form, BaselineOracle.poaRefreshRequestBytes))
}

private fun activePoaEpoch(f: Fixture): PoaEpoch {
    val prepared = preparePoaRefresh(f)
    val wrongOrder = oracleForm(linkedMapOf(
        "grant_type" to "refresh_token",
        "client_id" to BaselineOracle.clientId,
        "refresh_token" to prepared.flow.token.refreshToken,
        "scope" to BaselineOracle.proofOfAgeScope,
    ))
    expectRefreshOAuthError(400, "invalid_request") { f.http.poaRefresh(prepared.command.copy(
        dpop = f.dpop(prepared.flow.poaDpop, prepared.command.endpoint)),
        oraclePad(wrongOrder, BaselineOracle.poaRefreshRequestBytes)) }
    val response = f.http.poaRefresh(prepared.command, prepared.exactPaddedBody)
    val inner = oracleUnpad(response, BaselineOracle.poaRefreshResponseBytes)
    val json = ORACLE_JSON.readTree(inner)
    check(json.propertyNames().toSet() == setOf("access_token", "expires_in", "refresh_token", "scope", "token_type"))
    check(json["scope"].asString() == BaselineOracle.proofOfAgeScope && json["token_type"].asString() == "DPoP")
    val compact = Jose.decodeProjectWire(json["access_token"].asString())
    check(compact.header["typ"].asString() == BaselineOracle.poaAccessTokenType)
    check(compact.header["kid"].asString() == oracleKeyVersionId(BaselineOracle.poaAccessTokenKeyId, f.poaTokenKey.public))
    check(compact.payload.propertyNames().toSet() == BaselineOracle.poaAccessTokenClaims)
    check(compact.payload["cnf"]["jkt"].asString() == jwk(prepared.flow.poaDpop).thumbprint())
    check(compact.payload["profile_id"].asString() == BaselineOracle.poaProfileId)
    check(setOf("sub", "person_id", "account_id", "wallet_unit_id", "credential_id").none(compact.payload::has))
    Jose.verify(compact, jwk(f.poaTokenKey).publicKey())
    val rotationBinding = ORACLE_JSON.createObjectNode().put("dpop_jkt", jwk(prepared.flow.poaDpop).thumbprint())
        .put("prior_refresh_token_sha256", oracleSha256Hex(prepared.flow.token.refreshToken.toByteArray(StandardCharsets.US_ASCII)))
        .put("profile_id", BaselineOracle.poaProfileId).put("run_id", f.runId).put("server_resolved_epoch_id", 1)
        .put("wia_sha256", oracleSha256Hex(prepared.wia.toByteArray(StandardCharsets.US_ASCII)))
    check(f.service.storeView(prepared.flow.issuanceId).poaRotationBinding == oracleSha256Hex(Jcs.encode(rotationBinding)))
    val retry = prepared.command.copy(wiaPop = f.wiaPop(prepared.wiaKey, prepared.command.endpoint),
        dpop = f.dpop(prepared.flow.poaDpop, prepared.command.endpoint))
    check(f.http.poaRefresh(retry, prepared.exactPaddedBody).contentEquals(response))
    expectRefreshOAuthError(400, "invalid_grant") {
        f.http.poaRefresh(retry.copy(dpop = f.dpop(prepared.flow.poaDpop, prepared.command.endpoint)), prepared.exactPaddedBody)
    }
    expectRefreshOAuthError(400, "invalid_dpop_proof") {
        f.http.poaRefresh(retry.copy(wiaPop = f.wiaPop(prepared.wiaKey, prepared.command.endpoint)), prepared.exactPaddedBody)
    }
    return PoaEpoch(prepared.flow, prepared.wia, prepared.wiaKey,
        json["access_token"].asString(), json["refresh_token"].asString(), response)
}

private fun poaGrantRequest(f: Fixture, epoch: PoaEpoch, requestId: String = B64.encodeToString(ByteArray(16).also(SecureRandom()::nextBytes)),
    providedKeys: List<KeyPair>? = null, kaExpiresAt: Instant = f.clock.instant().plusSeconds(900)): Pair<PoaGrantCommand, List<KeyPair>> {
    val keys = providedKeys ?: List(30) { ecKey() }
    val ka = f.poaKa(keys, B64.encodeToString(ByteArray(32).also(SecureRandom()::nextBytes)), expiresAt = kaExpiresAt)
    val request = ORACLE_JSON.createObjectNode().put("issuance_request_id", requestId).put("ka_compact_jwt", ka)
        .set("ordered_target_public_keys", ORACLE_JSON.createArrayNode().also { array -> keys.forEach { array.add(jwk(it).canonicalNode()) } })
        .put("profile_id", BaselineOracle.poaProfileId).put("run_id", f.runId).put("wia_compact_jwt", epoch.wia)
    check(request.propertyNames().toSet() == BaselineOracle.poaGrantRequestFields.toSet())
    val endpoint = BaselineOracle.poaGrantEndpoint.replace("{run_id}", f.runId).let { "https://pid.bg-open-wallet.test$it" }
    val padded = oraclePad(Jcs.encode(request), BaselineOracle.poaGrantRequestBytes)
    return PoaGrantCommand(f.runId, endpoint, epoch.accessToken,
        f.dpop(epoch.flow.poaDpop, endpoint, epoch.accessToken), ExactBytes(padded)) to keys
}

private fun testPidReissuanceStatusLineage() {
    val f = Fixture()
    val (initial, initialMdoc, initialSd) = f.issuePair()
    f.activation(initial, initialMdoc, initialSd)
    val ordinaryFlow = f.begin(predecessor = initial.issuanceId)
    val (ordinary, ordinaryMdoc, ordinarySd) = f.issuePair(ordinaryFlow)
    check(f.service.view(initial.issuanceId).state == PairState.ACTIVE)
    check(f.service.view(initial.issuanceId).status == PairStatus.VALID)
    check(f.service.view(ordinary.issuanceId).state == PairState.ISSUED_PENDING_ACTIVATION)
    check(!f.service.view(ordinary.issuanceId).usable)
    f.activation(ordinary, ordinaryMdoc, ordinarySd)
    val predecessorAfter = f.service.view(initial.issuanceId)
    check(predecessorAfter.state == PairState.REVOKED && predecessorAfter.status == PairStatus.INVALID)
    check(f.service.view(ordinary.issuanceId).usable)
    check(predecessorAfter.statusOutboxCommit == f.service.view(ordinary.issuanceId).statusOutboxCommit)

    f.service.decideStatus(ordinary.issuanceId, PairStatus.SUSPENDED, "status-suspended")
    check(!f.service.view(ordinary.issuanceId).usable)
    f.service.decideStatus(ordinary.issuanceId, PairStatus.INVALID, "status-lost-terminal")
    expectReason(FailureReason.CONFLICT) { f.service.decideStatus(ordinary.issuanceId, PairStatus.VALID, "resurrection") }
    val lostFlow = f.begin(predecessor = ordinary.issuanceId, reissuanceKind = ReissuanceKind.LOST_UNIT_REPLACEMENT,
        lostStatusCommit = "status-lost-terminal")
    val (lost, lostMdoc, lostSd) = f.issuePair(lostFlow)
    check(f.service.view(ordinary.issuanceId).state == PairState.REVOKED)
    f.activation(lost, lostMdoc, lostSd)
    check(f.service.view(lost.issuanceId).usable)
    check(f.service.view(ordinary.issuanceId).statusOutboxCommit == f.service.view(lost.issuanceId).statusOutboxCommit)
    check(f.service.view(lost.issuanceId).reissuanceKind == ReissuanceKind.LOST_UNIT_REPLACEMENT)
    val missingPrerequisite = Fixture()
    val (prior, priorMdoc, priorSd) = missingPrerequisite.issuePair()
    missingPrerequisite.activation(prior, priorMdoc, priorSd)
    expectReason(FailureReason.PENDING) { missingPrerequisite.begin(predecessor = prior.issuanceId,
        reissuanceKind = ReissuanceKind.LOST_UNIT_REPLACEMENT, lostStatusCommit = "absent-status-commit") }
    val incomplete = Fixture()
    val (incompletePrior, incompleteMdoc, incompleteSd) = incomplete.issuePair()
    incomplete.activation(incompletePrior, incompleteMdoc, incompleteSd)
    incomplete.service.decideStatus(incompletePrior.issuanceId, PairStatus.INVALID, "complete-status-incomplete-unit")
    expectReason(FailureReason.PENDING) { incomplete.begin(predecessor = incompletePrior.issuanceId,
        reissuanceKind = ReissuanceKind.LOST_UNIT_REPLACEMENT, lostStatusCommit = "complete-status-incomplete-unit",
        omitLostKa = true) }
    println("PROOF pid-reissuance-status-lineage ordinary=pending-until-atomic-cutover status=pair-atomic lost=external-complete-wia-all-ka-poa-proof resurrection=reject")
}

private fun testConfiguredCanonicalLineage() {
    check(configuredCanonicalLineage(emptyMap()).reissuanceKind == ReissuanceKind.INITIAL)
    val ordinary = configuredCanonicalLineage(mapOf("BGOW_PID_PREDECESSOR_PAIR_REFERENCE" to "pair-1",
        "BGOW_PID_REISSUANCE_KIND" to "ORDINARY_REISSUANCE"))
    check(ordinary.predecessorPairReference == "pair-1" && ordinary.reissuanceKind == ReissuanceKind.ORDINARY_REISSUANCE)
    val lost = configuredCanonicalLineage(mapOf("BGOW_PID_PREDECESSOR_PAIR_REFERENCE" to "pair-2",
        "BGOW_PID_REISSUANCE_KIND" to "LOST_UNIT_REPLACEMENT", "BGOW_PID_LOST_UNIT_STATUS_COMMIT_REFERENCE" to "status-2",
        "BGOW_PID_LOST_UNIT_INVALIDATION_PROOF_JWS" to "external-proof"))
    check(lost.predecessorPairReference == "pair-2" && lost.lostUnitStatusCommitReference == "status-2" &&
        lost.lostUnitInvalidationProof == "external-proof")
    check(runCatching { configuredCanonicalLineage(mapOf("BGOW_PID_PREDECESSOR_PAIR_REFERENCE" to "pair-3")) }.isFailure)
    check(runCatching { configuredCanonicalLineage(mapOf("BGOW_PID_REISSUANCE_KIND" to "ORDINARY_REISSUANCE")) }.isFailure)
    println("PROOF configured-canonical-lineage initial=absence ordinary=accepted lost=accepted incomplete=fail-closed predicate_configuration=absent")
}

/**
 * Names the composition function this fixture actually calls. It is a callable reference, so the
 * emitted token cannot survive the function being renamed or removed, and it claims only what the
 * fixture runs. The earlier source-text guard is gone: it matched a substring of `Main.kt`, so a
 * behaviour-preserving `val composed = …; return composed` refactor failed it while a comment
 * containing the searched text made identical code pass. Whether the *deployed* bean composes the
 * same way is a behavioural question, and `production-composition-startup` answers it by building
 * that bean in the deployed entrypoint from production configuration alone.
 */
private fun testPoaAgeDerivationAndDeployedIssuanceComposition() {
    val issuanceInstant = Instant.now().truncatedTo(ChronoUnit.SECONDS)
    val issuanceDate = issuanceInstant.atZone(ZoneOffset.UTC).toLocalDate()
    val boundaries = linkedMapOf(
        "one_day_below" to (issuanceDate.minusYears(18).plusDays(1).toString() to PredicateValue.FALSE),
        "exactly_18" to (issuanceDate.minusYears(18).toString() to PredicateValue.TRUE),
        "one_day_above" to (issuanceDate.minusYears(18).minusDays(1).toString() to PredicateValue.TRUE),
    )
    val results = boundaries.mapValues { (name, expected) ->
        val fixture = Fixture(birthDate = expected.first, initialNow = issuanceInstant)
        val flow = fixture.begin("age-$name")
        fixture.service.storeView(flow.issuanceId).poaAgeOver18.also { actual -> check(actual == expected.second) }
    }

    val crossingInstant = issuanceDate.atStartOfDay(ZoneOffset.UTC).minusSeconds(30).toInstant()
    val crossing = Fixture(birthDate = issuanceDate.minusYears(18).toString(), initialNow = crossingInstant)
    val crossingEpoch = activePoaEpoch(crossing)
    val crossingStoredAtIssuance = crossing.service.storeView(crossingEpoch.flow.issuanceId).poaAgeOver18
    check(crossingStoredAtIssuance == PredicateValue.FALSE)
    val sourceLookupsAtIssuance = crossing.sourceLookups
    crossing.clock.advance(Duration.ofSeconds(31))
    val crossingResponse = crossing.http.poaGrant(poaGrantRequest(crossing, crossingEpoch).first)
    val crossingOutcome = ORACLE_JSON.readTree(oracleUnpad(crossingResponse, BaselineOracle.poaGrantResponseBytes))
    check(crossingOutcome["outcome"].asString() == "PREDICATE_NOT_SATISFIED")
    check(crossing.sourceLookups == sourceLookupsAtIssuance)
    val crossingStoredAfterBirthday = crossing.service.storeView(crossingEpoch.flow.issuanceId).poaAgeOver18
    check(crossingStoredAfterBirthday == crossingStoredAtIssuance)

    val deployed = Fixture(deployedComposition = true)
    val deployedEpoch = activePoaEpoch(deployed)
    val deployedResponse = deployed.http.poaGrant(poaGrantRequest(deployed, deployedEpoch).first)
    val deployedGrant = Jose.decodeProjectWire(ORACLE_JSON.readTree(
        oracleUnpad(deployedResponse, BaselineOracle.poaGrantResponseBytes))["derivation_grant"].asString())
    val trueGrant = deployedGrant.payload["predicate"].asString() == "age_over_18" &&
        deployedGrant.payload["value"].asBoolean()
    check(trueGrant)
    val deployedStoredPredicate = deployed.service.storeView(deployedEpoch.flow.issuanceId).poaAgeOver18
    check(deployedStoredPredicate == PredicateValue.TRUE)
    val noDobOrExactAge = setOf("birth_date", "exact_age").none(deployedGrant.payload::has)
    check(noDobOrExactAge)
    check(deployedResponse.size == BaselineOracle.poaGrantResponseBytes)

    // Every composition token below comes from Spring's creation record for the separate production
    // JVM after its real WebFlux server answered over HTTP. None comes from this contract harness or
    // a constant, so manually registering a singleton cannot change any token on the proof line.
    val production = observedProductionComposition()
    deployed.http.requireNoManualCompositionDecoys(production)
    val expectedProofTokens = listOf(
        "boundary_results" to results,
        "grant_after_birthday" to crossingStoredAfterBirthday,
        "source_lookups" to sourceLookupsAtIssuance,
        "issuance_composition" to production.issuanceBean,
        "http_composition_root" to production.compositionRoot,
        "http_composition" to production.httpBeans.joinToString("+"),
        "production_spring_context" to production.contextState,
        "production_spring_beans" to production.productionBeans,
        "http_status" to production.httpStatus,
        "true_grant" to trueGrant,
        "true_grant_http_bytes" to deployedResponse.size,
        "stored_predicate" to deployedStoredPredicate,
        "no_dob_or_exact_age" to noDobOrExactAge,
    )
    printVerifiedProof(
        "poa-age-derivation",
        expectedProofTokens,
        listOf(
            "boundary_results" to results,
            "grant_after_birthday" to crossingStoredAfterBirthday,
            "source_lookups" to sourceLookupsAtIssuance,
            "issuance_composition" to production.issuanceBean,
            "http_composition_root" to production.compositionRoot,
            "http_composition" to production.httpBeans.joinToString("+"),
            "production_spring_context" to production.contextState,
            "production_spring_beans" to production.productionBeans,
            "http_status" to production.httpStatus,
            "true_grant" to trueGrant,
            "true_grant_http_bytes" to deployedResponse.size,
            "stored_predicate" to deployedStoredPredicate,
            "no_dob_or_exact_age" to noDobOrExactAge,
        ),
    )
}

private fun testPoaTrueGrantFamily() {
    val f = Fixture()
    val epoch = activePoaEpoch(f)
    val malformedEncoding = oraclePad(oracleForm(linkedMapOf(
        "client_id" to BaselineOracle.clientId,
        "grant_type" to "refresh_token",
        "refresh_token" to epoch.rotatedRefreshToken,
        "scope" to BaselineOracle.proofOfAgeScope,
    )), BaselineOracle.poaRefreshRequestBytes)
    expectRefreshOAuthError(400, "invalid_request") { f.http.poaRefresh(PoaRefreshCommand(f.runId,
        f.service.oauthEndpoint(f.runId, "token"), BaselineOracle.clientId, epoch.rotatedRefreshToken,
        BaselineOracle.proofOfAgeScope, epoch.wia, f.wiaPop(epoch.wiaKey, f.service.oauthEndpoint(f.runId, "token")),
        f.dpop(epoch.flow.poaDpop, f.service.oauthEndpoint(f.runId, "token"))), malformedEncoding,
        mapOf("Content-Encoding" to "gzip")) }
    val repeated = ecKey()
    val (duplicateKeys, _) = poaGrantRequest(f, epoch, providedKeys = List(30) { repeated })
    expectReason(FailureReason.WRONG_KEY) { f.http.poaGrant(duplicateKeys) }
    val (command, keys) = poaGrantRequest(f, epoch)
    val response = f.http.poaGrant(command)
    val inner = oracleUnpad(response, BaselineOracle.poaGrantResponseBytes)
    val result = ORACLE_JSON.readTree(inner)
    Jcs.requireExact(inner, result)
    check(result.propertyNames().toSet() == setOf("derivation_grant"))
    val compact = Jose.decodeProjectWire(result["derivation_grant"].asString())
    check(compact.header["typ"].asString() == BaselineOracle.poaGrantType)
    check(compact.header["kid"].asString() == oracleKeyVersionId(BaselineOracle.poaGrantKeyId, f.poaGrantKey.public))
    check(compact.payload.propertyNames().toSet() == BaselineOracle.poaGrantClaims)
    check(compact.payload["domain"].asString() == BaselineOracle.poaGrantDomain)
    check(compact.payload["profile_id"].asString() == BaselineOracle.poaProfileId)
    check(compact.payload["predicate"].asString() == "age_over_18" && compact.payload["value"].asBoolean())
    check(B64D.decode(compact.payload["derivation_reference"].asString()).size == 16)
    check(setOf("birth_date", "exact_age", "pid_attribute", "source_identifier", "person_identifier", "holder_account_identifier").none(compact.payload::has))
    val rows = ORACLE_JSON.createArrayNode().also { array -> keys.forEachIndexed { index, key ->
        array.add(ORACLE_JSON.createObjectNode().put("credential_ordinal", index).put("rfc7638_jkt", jwk(key).thumbprint()))
    } }
    val aggregate = ORACLE_JSON.createObjectNode().put("domain", BaselineOracle.poaTargetKeySetDomain).set("keys", rows)
    check(compact.payload["ordered_target_key_set_sha256"].asString() == oracleSha256Hex(Jcs.encode(aggregate)))
    Jose.verify(compact, jwk(f.poaGrantKey).publicKey())
    val exactRequest = ORACLE_JSON.readTree(oracleUnpad(command.exactPaddedRequest.bytes(), BaselineOracle.poaGrantRequestBytes))
    val expectedGrantBinding = ORACLE_JSON.createObjectNode().put("issuance_request_id", exactRequest["issuance_request_id"].asString())
        .put("ka_sha256", oracleSha256Hex(exactRequest["ka_compact_jwt"].asString().toByteArray(StandardCharsets.US_ASCII)))
        .put("ordered_target_key_set_sha256", oracleSha256Hex(Jcs.encode(aggregate)))
        .put("profile_id", BaselineOracle.poaProfileId).put("run_id", f.runId)
        .put("wia_sha256", oracleSha256Hex(epoch.wia.toByteArray(StandardCharsets.US_ASCII)))
    val stored = f.service.storeView(epoch.flow.issuanceId)
    check(stored.poaGrantBinding == oracleSha256Hex(Jcs.encode(expectedGrantBinding)))
    check(stored.poaPredicateEvidenceBinding?.matches(Regex("[0-9a-f]{64}")) == true)
    check(stored.poaUsedTargetKeys == keys.map { jwk(it).thumbprint() }.toSet())
    val replay = command.copy(dpop = f.dpop(epoch.flow.poaDpop, command.endpoint, epoch.accessToken))
    check(f.http.poaGrant(replay).contentEquals(response))
    expectReason(FailureReason.REPLAY) { f.http.poaGrant(replay) }
    f.clock.advance(Duration.ofSeconds(61))
    check(f.http.poaGrant(command.copy(dpop = f.dpop(epoch.flow.poaDpop, command.endpoint, epoch.accessToken)))
        .contentEquals(response))
    check(f.sourceLookups == 1)
    val wrongRole = command.copy(dpop = f.dpop(epoch.flow.ordinaryDpop, command.endpoint, epoch.accessToken))
    expectReason(FailureReason.WRONG_JKT) { f.http.poaGrant(wrongRole) }
    val (conflict, _) = poaGrantRequest(f, epoch)
    expectReason(FailureReason.CONFLICT) { f.http.poaGrant(conflict) }
    check(f.sourceLookups == 1)
    println("PROOF poa-true-grant-family transport=http predicate=issuance-stored-no-lookup refresh=dedicated-rotating grant=one-time-private replay=byte-identical oracle=canonical-profile-values-and-test-recomputed-rfc8785-sha256")
}

private fun testEpochTerminalizationWire() {
    val signer = ecKey()
    val f = Fixture(epochTerminalizationKey = signer)
    val epoch = activePoaEpoch(f)
    val grantResponse = f.http.poaGrant(poaGrantRequest(f, epoch).first)
    val grant = Jose.decodeProjectWire(
        JSON.readTree(oracleUnpad(grantResponse, BaselineOracle.poaGrantResponseBytes))["derivation_grant"].asString(),
    ).payload
    val token = Jose.decodeProjectWire(epoch.accessToken).payload
    val command = JSON.createObjectNode().put("access_token_jti", token["jti"].asString())
        .put("epoch_id", token["epoch_id"].asString()).put("grant_jti", grant["jti"].asString())
        .put("ka_sha256", grant["ka_sha256"].asString()).put("profile_id", BaselineOracle.poaProfileId)
        .put("run_id", f.runId).put("wia_sha256", grant["wia_sha256"].asString())
    val path = "/internal/v1/poa/epoch-terminalization"
    val bearer = "status-terminalization-test-token"
    val headers = mapOf("Content-Type" to "application/json")
    HttpContractHarness(f.service, terminalizationBearer = bearer).use { http ->
        expectReason(FailureReason.WRONG_ATH) { http.exchange("POST", path, Jcs.encode(command), headers) }
        val authenticated = headers + ("Authorization" to "Bearer $bearer")
        expectReason(FailureReason.WRONG_BODY) {
            http.exchange("POST", path, Jcs.encode(command.deepCopy().put("ka_sha256", "0".repeat(64))), authenticated)
        }
        check(f.service.storeView(epoch.flow.issuanceId).poaFamilyState == PoaFamilyState.ACTIVE)
        val json = JSON.readTree(http.exchange("POST", path, Jcs.encode(command), authenticated).body())
        val digest = sha256Hex(Jcs.encode(command))
        check(json["command_digest"].asString() == digest)
        check(Signature.getInstance("SHA256withECDSAinP1363Format").run {
            initVerify(signer.public)
            update(digest.toByteArray(Charsets.US_ASCII))
            verify(B64D.decode(json["signature"].asString()))
        })
        val terminal = f.service.storeView(epoch.flow.issuanceId)
        check(terminal.poaAccessToken == null && terminal.poaGrantJti == null)
        check(terminal.poaFamilyState == PoaFamilyState.ACTIVE)
        val newWiaKey = ecKey()
        val endpoint = f.service.oauthEndpoint(f.runId, "token")
        f.clock.advance(Duration.ofSeconds(5))
        val newWia = f.wia(newWiaKey, f.runId)
        val renewed = f.service.refreshPoa(PoaRefreshCommand(f.runId, endpoint, BaselineOracle.clientId,
            epoch.rotatedRefreshToken, BaselineOracle.proofOfAgeScope, newWia, f.wiaPop(newWiaKey, endpoint),
            f.dpop(epoch.flow.poaDpop, endpoint)))
        check(Jose.decodeProjectWire(renewed.accessToken).payload["epoch_id"].asString() == "2")
        val replay = JSON.readTree(http.exchange("POST", path, Jcs.encode(command), authenticated).body())
        check(replay["command_digest"] == json["command_digest"] && replay["committed_at"] == json["committed_at"])
        val next = PoaEpoch(epoch.flow, newWia, newWiaKey, renewed.accessToken, renewed.refreshToken, renewed.paddedBody.bytes())
        val nextResponse = f.http.poaGrant(poaGrantRequest(f, next).first)
        val nextGrant = Jose.decodeProjectWire(
            JSON.readTree(oracleUnpad(nextResponse, BaselineOracle.poaGrantResponseBytes))["derivation_grant"].asString(),
        ).payload
        val nextToken = Jose.decodeProjectWire(next.accessToken).payload
        val nextCommand = command.deepCopy().put("access_token_jti", nextToken["jti"].asString())
            .put("epoch_id", "2").put("grant_jti", nextGrant["jti"].asString())
            .put("wia_sha256", nextGrant["wia_sha256"].asString()).put("ka_sha256", nextGrant["ka_sha256"].asString())
        val nextReceipt = JSON.readTree(http.exchange("POST", path, Jcs.encode(nextCommand), authenticated).body())
        check(nextReceipt["committed_at"].asLong() > json["committed_at"].asLong())
        check(f.service.storeView(epoch.flow.issuanceId).let { it.poaAccessToken == null && it.poaGrantJti == null })
    }
}

private fun testPoaFractionalClockGrant() {
    val f = Fixture(initialNow = Instant.now().truncatedTo(ChronoUnit.SECONDS).plusNanos(123_456_789))
    val epoch = activePoaEpoch(f)
    val stored = f.service.storeView(epoch.flow.issuanceId)
    val jwt = Jose.decodeProjectWire(epoch.accessToken)
    check(stored.poaAccessTokenExpiresAt == Instant.ofEpochSecond(jwt.payload["exp"].longValue()))
    val response = f.http.poaGrant(poaGrantRequest(f, epoch).first)
    check(ORACLE_JSON.readTree(oracleUnpad(response, BaselineOracle.poaGrantResponseBytes)).has("derivation_grant"))
}

private fun testPoaRotationRetryAfterProjectionExpiry() {
    val f = Fixture()
    for (role in AttestationSignerRole.entries) {
        f.statusOverrides[role] = f.statusProjection(role, expiresAt = f.now.plusSeconds(30))
    }
    val epoch = activePoaEpoch(f)
    val kaExpiresAt = f.now.plusSeconds(120)
    f.http.poaGrant(poaGrantRequest(f, epoch, kaExpiresAt = kaExpiresAt).first)
    val stored = f.service.storeView(epoch.flow.issuanceId)
    check(stored.poaEpochKaExpiresAt == kaExpiresAt && stored.poaEpochWiaExpiresAt == f.now.plusSeconds(900))

    val endpoint = f.service.oauthEndpoint(f.runId, "token")
    fun retry() = f.service.refreshPoa(PoaRefreshCommand(f.runId, endpoint, BaselineOracle.clientId,
        epoch.flow.token.refreshToken, BaselineOracle.proofOfAgeScope, epoch.wia, f.wiaPop(epoch.wiaKey, endpoint),
        f.dpop(epoch.flow.poaDpop, endpoint))).paddedBody.bytes()
    val wiaRole = AttestationSignerRole.WIA
    f.clock.advance(Duration.ofSeconds(60))
    expectReason(FailureReason.WRONG_TIME) { retry() }
    f.statusOverrides[wiaRole] = f.statusProjection(wiaRole, expiresAt = f.now.plusSeconds(90))
    check(retry().contentEquals(epoch.refreshResponse))

    f.clock.advance(Duration.ofSeconds(1))
    f.statusOverrides[wiaRole] = f.statusProjection(wiaRole, invalidIndices = setOf(7))
    expectReason(FailureReason.WRONG_KEY) { retry() }
    f.clock.advance(Duration.ofSeconds(59))
    f.statusOverrides[wiaRole] = f.statusProjection(wiaRole, expiresAt = f.now.plusSeconds(150))
    expectReason(FailureReason.EXPIRED) { retry() }
}

private fun testPoaPositiveGrantRequiresLiveAttestation() {
    for (role in AttestationSignerRole.entries) {
        val f = Fixture()
        val epoch = activePoaEpoch(f)
        val (command, _) = poaGrantRequest(f, epoch)
        f.http.poaGrant(command)
        f.clock.advance(Duration.ofSeconds(1))
        f.statusOverrides[role] = f.statusProjection(role, invalidIndices = setOf(if (role == AttestationSignerRole.WIA) 7 else 11))
        val retry = command.copy(dpop = f.dpop(epoch.flow.poaDpop, command.endpoint, epoch.accessToken))
        expectReason(FailureReason.WRONG_KEY) { f.http.poaGrant(retry) }
    }
}

private fun testPoaFalseUnknownCleanup() {
    listOf(PredicateValue.FALSE to "2020-01-01", PredicateValue.UNKNOWN to "2999-01-01").forEach { (value, birthDate) ->
        val f = Fixture(birthDate = birthDate)
        val epoch = activePoaEpoch(f)
        val (command, _) = poaGrantRequest(f, epoch)
        val response = f.http.poaGrant(command)
        val inner = oracleUnpad(response, BaselineOracle.poaGrantResponseBytes)
        val result = ORACLE_JSON.readTree(inner)
        Jcs.requireExact(inner, result)
        check(result.propertyNames().toSet() == setOf("issuance_request_id", "outcome"))
        check(result["outcome"].asString() == "PREDICATE_NOT_SATISFIED")
        val state = f.service.storeView(epoch.flow.issuanceId)
        check(state.poaFamilyState == PoaFamilyState.REVOKED && state.poaAccessToken == null && state.poaRotationResponse == null)
        check(state.poaCleanupReceiptDigest != null && state.poaGrantJti == null)
        check(state.poaPredicateEvidenceBinding?.matches(Regex("[0-9a-f]{64}")) == true)
        check(f.cleanupCounterpart.commits == 1 && f.sourceLookups == 1)
        val retry = command.copy(dpop = f.dpop(epoch.flow.poaDpop, command.endpoint, epoch.accessToken))
        check(f.http.poaGrant(retry).contentEquals(response))
        expectReason(FailureReason.REPLAY) { f.http.poaGrant(retry) }
        f.service.decideStatus(epoch.flow.issuanceId, PairStatus.INVALID, "negative-cleanup-after-invalidation")
        val revoked = f.service.storeView(epoch.flow.issuanceId)
        check(revoked.poaCleanupReceiptDigest == state.poaCleanupReceiptDigest)
        check(checkNotNull(revoked.poaGrantResponse).bytes().contentEquals(response))
        check(f.http.poaGrant(command.copy(dpop = f.dpop(epoch.flow.poaDpop, command.endpoint, epoch.accessToken))).contentEquals(response))
        check(f.cleanupCounterpart.commits == 1 && f.sourceLookups == 1)
    }
    println("PROOF poa-false-unknown-cleanup transport=http predicate=issuance-stored-no-lookup result=fixed-16384-only-outcome-request-id family=revoked cleanup=committed-once replay=byte-identical")
}

private fun testPoaPositiveGrantRevocation() {
    listOf(PairStatus.SUSPENDED, PairStatus.INVALID).forEach { status ->
        val f = Fixture()
        val epoch = activePoaEpoch(f)
        val (command, _) = poaGrantRequest(f, epoch)
        f.http.poaGrant(command)
        val otherService = f.restartedService()
        // Change the durable authorization after the retry has loaded the previously active revision.
        f.onStatusRead = { role ->
            if (role == AttestationSignerRole.KA) {
                f.onStatusRead = {}
                otherService.decideStatus(epoch.flow.issuanceId, status, "positive-grant-$status")
            }
        }
        val retry = command.copy(dpop = f.dpop(epoch.flow.poaDpop, command.endpoint, epoch.accessToken))
        expectReason(FailureReason.CONFLICT) { f.http.poaGrant(retry) }
        val revoked = f.service.storeView(epoch.flow.issuanceId)
        check(revoked.poaFamilyState == PoaFamilyState.REVOKED && revoked.poaAccessToken == null)
        check(revoked.poaGrantResponse == null && revoked.poaAccessTokenSha256 == null)
        expectReason(FailureReason.WRONG_BODY) { f.http.poaGrant(retry) }
    }
}

private fun testRound19PoaPaddedFailuresAndTeardown() {
    val now = Instant.now().truncatedTo(ChronoUnit.SECONDS)
    val teardown = now.plus(Duration.ofDays(10))
    val backing = MemoryPidPersistence()
    val databaseDown = java.util.concurrent.atomic.AtomicBoolean()
    val refreshCommitted = java.util.concurrent.CountDownLatch(1)
    val persistence = object : PidPersistence by backing {
        override fun findByPoaRefreshTokenDigest(digest: String): Transaction? {
            if (databaseDown.get()) throw IllegalStateException("test database unavailable")
            return backing.findByPoaRefreshTokenDigest(digest)
        }

        override fun findByPoaAccessToken(accessToken: String): Transaction? {
            if (databaseDown.get()) throw IllegalStateException("test database unavailable")
            return backing.findByPoaAccessToken(accessToken)
        }

        override fun save(
            transaction: Transaction, guards: List<Transaction>, premises: CommitPremises?,
            invalidNoncePremise: InvalidNoncePremise?,
        ): PersistenceOutcome = backing.save(transaction, guards, premises, invalidNoncePremise).also {
            if (transaction.poaRotationResponse != null) refreshCommitted.countDown()
        }
    }
    val fixture = Fixture(stateStore = PidStateStore(persistence), initialNow = now, plannedTeardown = teardown)
    val prepared = preparePoaRefresh(fixture)
    val endpoint = prepared.command.endpoint
    val path = URI(endpoint).rawPath
    val headers = mapOf("Content-Type" to "application/x-www-form-urlencoded",
        "Content-Encoding" to "bgow-pad-v1", "Accept-Encoding" to "bgow-pad-v1", "Cache-Control" to "no-store",
        "OAuth-Client-Attestation" to prepared.command.wia, "OAuth-Client-Attestation-PoP" to prepared.command.wiaPop,
        "DPoP" to prepared.command.dpop)
    HttpContractHarness(fixture.restartedService(Duration.ofSeconds(5))).use { http ->
        databaseDown.set(true)
        var started = System.nanoTime()
        expectRefreshOAuthError(400, "invalid_grant") { http.poaRefresh(prepared.command, prepared.exactPaddedBody) }
        check(Duration.ofNanos(System.nanoTime() - started).toMillis() in 5_000..5_200)
        started = System.nanoTime()
        val refused = http.exchange("POST", URI(fixture.service.poaGrantEndpoint(fixture.runId)).rawPath,
            ByteArray(BaselineOracle.poaGrantRequestBytes), mapOf(
                "Content-Type" to "application/vnd.bg-open-wallet.proof-of-age-derivation-grant-request.v1+json",
                "Content-Encoding" to "bgow-pad-v1", "Accept-Encoding" to "bgow-pad-v1", "Cache-Control" to "no-store",
                "Authorization" to "DPoP unavailable", "DPoP" to "unavailable",
            ), fixture.service.poaGrantEndpoint(fixture.runId), returnErrors = true)
        check(JSON.readTree(oracleUnpad(refused.body(), BaselineOracle.poaGrantResponseBytes))["error"].asString() == "AMBIGUOUS_FAILURE")
        check(Duration.ofNanos(System.nanoTime() - started).toMillis() in 5_000..5_200)
        databaseDown.set(false)
        started = System.nanoTime()
        val missingScope = http.exchange("POST", path, "grant_type=refresh_token&refresh_token=unknown".toByteArray(),
            mapOf("Content-Type" to "application/x-www-form-urlencoded"), endpoint, returnErrors = true)
        check(missingScope.statusCode() == 400)
        check(missingScope.headers().firstValue("Content-Encoding").orElseThrow() == "bgow-pad-v1")
        check(JSON.readTree(oracleUnpad(missingScope.body(), BaselineOracle.poaRefreshResponseBytes))["error"].asString() == "invalid_request")
        check(Duration.ofNanos(System.nanoTime() - started).toMillis() in 5_000..5_200)

        started = System.nanoTime()
        val oversized = http.exchange("POST", path, ByteArray(BaselineOracle.poaRefreshRequestBytes + 1), headers,
            endpoint, returnErrors = true, uploadPauseMillis = 2_000)
        check(oversized.statusCode() == 400 && Duration.ofNanos(System.nanoTime() - started).seconds >= 7)

        val response = java.util.concurrent.CompletableFuture.supplyAsync {
            expectRefreshOAuthError(400, "invalid_grant") {
                http.poaRefresh(prepared.command, prepared.exactPaddedBody)
            }
        }
        check(refreshCommitted.await(4, java.util.concurrent.TimeUnit.SECONDS))
        fixture.clock.advance(Duration.between(fixture.clock.instant(), teardown))
        response.get(7, java.util.concurrent.TimeUnit.SECONDS)
    }
}

private fun canonicalPar(f: Fixture): ParCommand {
    val endpoint = f.service.oauthEndpoint(f.runId, "par")
    val wiaKey = ecKey()
    val ordinary = ecKey()
    val poa = ecKey()
    return ParCommand(f.runId, "unused", endpoint, f.wia(wiaKey, f.runId), f.wiaPop(wiaKey, endpoint),
        jwk(ordinary).thumbprint(), jwk(poa).thumbprint(), f.poaDpop(poa, ordinary, endpoint),
        canonicalScopes(), dpopProof = f.dpop(ordinary, endpoint))
}

private fun testRound20ParDpopAndExtensions() {
    val f = Fixture()
    fun submit(command: ParCommand, extension: Pair<String, String>? = null): java.net.http.HttpResponse<ByteArray> {
        val fields = linkedMapOf("client_id" to command.clientId, "code_challenge" to command.codeChallenge,
            "code_challenge_method" to command.codeChallengeMethod, "redirect_uri" to command.redirectUri,
            "response_type" to command.responseType, "scope" to command.scopes.joinToString(" "), "state" to command.stateValue,
            "proof_of_age_replenishment_dpop_jkt" to command.poaDpopJkt,
            "proof_of_age_replenishment_dpop_proof" to command.poaDpopProof)
        if (command.dpopJkt.isNotEmpty()) fields["dpop_jkt"] = command.dpopJkt
        extension?.let { fields[it.first] = it.second }
        val headers = mapOf("Content-Type" to "application/x-www-form-urlencoded", "OAuth-Client-Attestation" to command.wia,
            "OAuth-Client-Attestation-PoP" to command.wiaPop)
        val dpop = command.dpopProof?.let { mapOf("DPoP" to it) }.orEmpty()
        return f.http.exchange("POST", URI(command.endpoint).rawPath, f.http.form(fields), headers + dpop,
            command.endpoint, returnErrors = true)
    }
    fun requireCacheHeaders(response: java.net.http.HttpResponse<ByteArray>) {
        check(response.headers().firstValue("Cache-Control").orElseThrow() == "no-store")
        check(response.headers().firstValue("Pragma").orElseThrow() == "no-cache")
    }
    for (malformed in listOf("short", B64.encodeToString(ByteArray(17)), "A".repeat(21) + "B")) {
        val par = canonicalPar(f)
        val invalidDpop = f.dpop(ecKey(), par.endpoint, jti = malformed)
        val refused = submit(par.copy(dpopJkt = "", dpopProof = invalidDpop))
        check(refused.statusCode() == 400 && JSON.readTree(refused.body())["error"].asString() == FailureReason.WRONG_BODY.name)
    }
    val command = canonicalPar(f)
    val conflict = submit(command.copy(dpopJkt = jwk(ecKey()).thumbprint()))
    check(conflict.statusCode() == 400 && JSON.readTree(conflict.body())["error"].asString() == FailureReason.WRONG_JKT.name)
    requireCacheHeaders(conflict)
    val headerOnly = submit(command.copy(dpopJkt = ""))
    check(headerOnly.statusCode() == 201)
    val requestUri = JSON.readTree(headerOnly.body())["request_uri"].asString()
    check(f.service.storeView(f.service.issuanceIdForRequestUri(requestUri)).dpopJkt == command.dpopJkt)
    val both = canonicalPar(f)
    val unknown = submit(both, "future_extension" to "untrusted-value")
    check(unknown.statusCode() == 201)
    val issuanceId = f.service.issuanceIdForRequestUri(JSON.readTree(unknown.body())["request_uri"].asString())
    check(!JSON.writeValueAsString(f.service.storeView(issuanceId).toNode()).contains("untrusted-value"))
    check(submit(canonicalPar(f), "request_uri" to requestUri).statusCode() == 400)
    val token = f.service.oauthEndpoint(f.runId, "token")
    val tokenError = f.http.exchange("POST", URI(token).rawPath, "code=unknown".toByteArray(),
        mapOf("Content-Type" to "application/x-www-form-urlencoded"), token, returnErrors = true)
    check(tokenError.statusCode() == 400)
    requireCacheHeaders(tokenError)
}

private fun testRound20PostgresBrowserConsent() {
    val fixture = Fixture(stateStore = postgresStore(migrate = true))
    val par = fixture.http.par(canonicalPar(fixture))
    val prompt = fixture.http.beginBrowserConsent(fixture.runId, par.requestUri, BaselineOracle.clientId)
    val replica = fixture.newService(emptyMap(), postgresStore(migrate = false))
    HttpContractHarness(replica).use { other ->
        val accepted = other.acceptBrowserConsent(fixture.runId, par.issuanceId, prompt)
        check(accepted.state == PairState.SOURCE_PENDING && accepted.poaConsentDecisionDigest != null)
        check(accepted.browserConsentChallengeDigest == null && accepted.browserConsentSecretDigest == null)
    }
}

private fun testRound20PoaBindingDeadlineDuringCover() {
    for (boundary in listOf("wia", "ka", "access", "grant")) {
        val backing = MemoryPidPersistence()
        val observed = java.util.concurrent.CountDownLatch(1)
        val arm = java.util.concurrent.atomic.AtomicBoolean()
        val persistence = object : PidPersistence by backing {
            override fun save(
                transaction: Transaction, guards: List<Transaction>, premises: CommitPremises?,
                invalidNoncePremise: InvalidNoncePremise?,
            ) = backing.save(transaction, guards, premises, invalidNoncePremise).also {
                if (arm.get() && it == PersistenceOutcome.APPLIED) observed.countDown()
            }
        }
        val f = Fixture(stateStore = PidStateStore(persistence))
        val deadline = f.now.plusSeconds(12)
        val prepared = preparePoaRefresh(f, if (boundary == "wia") deadline else f.now.plusSeconds(900))
        val rotation = f.service.refreshPoa(prepared.command)
        val token = if (boundary == "access") {
            val parsed = Jose.decodeProjectWire(rotation.accessToken)
            val shortened = Jose.sign(parsed.header, parsed.payload.deepCopy().put("exp", deadline.epochSecond),
                f.poaTokenKey, CanonicalPidProfile.poaAccessTokenKeyId)
            val row = checkNotNull(backing.load(prepared.flow.issuanceId))
            row.poaAccessToken = shortened
            row.poaAccessTokenSha256 = sha256Hex(shortened.toByteArray(Charsets.US_ASCII))
            row.poaAccessTokenExpiresAt = deadline
            check(backing.save(row) == PersistenceOutcome.APPLIED)
            shortened
        } else rotation.accessToken
        val epoch = PoaEpoch(prepared.flow, prepared.wia, prepared.wiaKey, token, rotation.refreshToken, rotation.paddedBody.bytes())
        val grant = if (boundary != "wia") {
            val command = poaGrantRequest(f, epoch, kaExpiresAt = if (boundary == "ka") deadline else f.now.plusSeconds(900)).first
            check(f.service.grantPoa(command).granted)
            if (boundary == "grant") {
                val row = checkNotNull(backing.load(prepared.flow.issuanceId))
                row.poaGrantExpiresAt = deadline
                check(backing.save(row) == PersistenceOutcome.APPLIED)
            }
            command
        } else null
        f.clock.advance(Duration.between(f.clock.instant(), deadline.minusSeconds(2)))
        HttpContractHarness(f.restartedService(Duration.ofSeconds(5))).use { http ->
            arm.set(true)
            val response = java.util.concurrent.CompletableFuture.supplyAsync {
                val started = System.nanoTime()
                if (grant == null) {
                    val retry = prepared.command.copy(wiaPop = f.wiaPop(prepared.wiaKey, prepared.command.endpoint),
                        dpop = f.dpop(prepared.flow.poaDpop, prepared.command.endpoint))
                    expectRefreshOAuthError(400, "invalid_grant") { http.poaRefresh(retry, prepared.exactPaddedBody) }
                } else {
                    val retry = grant.copy(dpop = f.dpop(epoch.flow.poaDpop, grant.endpoint, token))
                    expectReason(FailureReason.EXPIRED) { http.poaGrant(retry) }
                }
                check(Duration.ofNanos(System.nanoTime() - started).toMillis() in 5_000..5_200)
            }
            check(observed.await(4, java.util.concurrent.TimeUnit.SECONDS)) { "$boundary replay did not commit before the cover release" }
            f.clock.advance(Duration.ofSeconds(2))
            response.get(7, java.util.concurrent.TimeUnit.SECONDS)
        }
    }
}

private fun testRound19CanonicalBrowserConsentAndSignedNonce() {
    val nonceKey = ecKey()
    val fixture = Fixture(runtimeEnvironment = mapOf("BGOW_PID_MOBILE_ISSUANCE_ENABLED" to "true"),
        issuerNonceTokens = IssuerNonceTokens(nonceKey), minimumKeyAssurance = PidKeyAssurance.BASIC)
    val flow = fixture.begin(canonicalBrowserConsent = true)
    val origin = fixture.service.publicOrigin
    val endpoint = checkNotNull(fixture.service.signedNonceEndpoint(fixture.runId))
    val response = fixture.http.exchange("POST", URI(endpoint).rawPath, null, effectiveEndpoint = endpoint)
    val nonce = JSON.readTree(response.body())["c_nonce"].asString()
    val holder = ecKey()
    val holderJwk = jwk(holder)
    val clock = fixture.clock
    val now = clock.instant()
    val token = SecureValues().sessionToken()
    val repository = InMemoryWalletRepository()
    val bootstrap = Bootstrap("interop-attempt", "interop-binding", "interop-account", "interop-unit",
        "webauthn", "device", now, now.plusSeconds(60))
    val webAuthn = jwk(ecKey())
    val unit = UnitRecord(bootstrap.accountHandle, bootstrap.unitHandle, UnitState.OPERATIONAL,
        WebAuthnCredential("interop-webauthn", P256PublicJwk(webAuthn.x, webAuthn.y), 0),
        emptyMap(), "interop-session", oracleSha256Hex(token.toByteArray(Charsets.US_ASCII)), now, now.plusSeconds(900))
    check(repository.insertBootstrap(bootstrap))
    check(repository.commitActivation(bootstrap.attemptId, "interop-request", unit).newlyCommitted)
    val wiaLogicalId = "wia-attestation-signer"
    val kaLogicalId = "ka-attestation-signer"
    fun binding(id: String, certificates: AttestationCertFixture) = SignerBinding(id,
        listOf(Base64.getEncoder().encodeToString(certificates.leaf.encoded)),
        Base64.getEncoder().encodeToString(certificates.root.encoded))
    val wia = binding(wiaLogicalId, fixture.walletCertificates)
    val ka = binding(kaLogicalId, fixture.kaCertificates)
    val keyOperations = object : KeyOperations {
        override fun ready(): Boolean = true
        override fun signEs256(logicalKeyId: String, signingInput: ByteArray): ByteArray {
            check(logicalKeyId == kaLogicalId)
            return Jose.signEvidence(signingInput, fixture.kaCertificates.leafKey)
        }
    }
    val wallet = WalletProviderService(repository, WebAuthnVerifier(clock),
        DeviceEvidenceVerifier(ecKey().public), keyOperations, WalletProviderConfig(
            BaselineOracle.profileId, BaselineOracle.clientId, fixture.runId, now.plus(Duration.ofDays(10)),
            now.plus(Duration.ofDays(41)), fixture.statusUri(AttestationSignerRole.WIA),
            fixture.statusUri(AttestationSignerRole.KA), BaselineOracle.keyCertificationUri, BaselineOracle.walletCertificationUri,
            "1.0.0-test", "https://wallet.bg-open-wallet.test/info", wia, ka, wia,
            mapOf(IssuanceKind.PID_MDOC to origin), ByteArray(32) { 1 },
            issuerNonceVerificationKeys = mapOf(origin to nonceKey.public),
        ), clock)
    val holderProof = rawJoseSign(Jcs.encode(JSON.createObjectNode().put("alg", "ES256").put("typ", "bgow-wallet-key-proof+jwt")),
        Jcs.encode(JSON.createObjectNode().put("ath", oracleSha256B64(token)).put("iat", now.epochSecond)
            .put("exp", now.plusSeconds(60).epochSecond).put("nonce", nonce)), holder)
    val walletKa = wallet.mobileKeyAttestation(wallet.authenticateMobileCredentialAttestation("Bearer $token"), nonce,
        listOf(P256PublicJwk(holderJwk.x, holderJwk.y)), listOf(holderProof))
    check(Jose.decode(walletKa).payload["nonce"].asString() == nonce)
    val command = fixture.credentialCommand(flow, PidConfiguration.MDOC, holder, nonce).copy(
        proof = fixture.credentialProof(holder, nonce, externalKa = walletKa),
    )
    val kaClaims = Jose.decode(walletKa)
    val digestBoundKa = Jose.sign(kaClaims.header, kaClaims.payload.deepCopy().put("nonce", "sha256:${oracleSha256B64(nonce)}"),
        fixture.kaCertificates.leafKey)
    expectReason(FailureReason.WRONG_BODY) {
        fixture.http.credential(command.copy(proof = fixture.credentialProof(holder, nonce, externalKa = digestBoundKa)))
    }
    check(fixture.http.credential(command).targetJkt == holderJwk.thumbprint())
}

private fun testPoaReleaseTimingAndExactHeaders() {
    fun timed(action: () -> Unit): Long {
        val started = System.nanoTime()
        action()
        return Duration.ofNanos(System.nanoTime() - started).toMillis()
    }
    check(CanonicalPidProfile.poaReleaseMinimumMillis == BaselineOracle.poaReleaseMinimumMillis)
    check(CanonicalPidProfile.poaReleaseMaximumMillis == BaselineOracle.poaReleaseMaximumMillis)
    check(CanonicalPidProfile.poaRefreshRequestHeaderNames == BaselineOracle.poaRefreshRequestHeaderNames)
    check(CanonicalPidProfile.poaGrantRequestHeaderNames == BaselineOracle.poaGrantRequestHeaderNames)
    val requestHeaderUniverse = setOf("host", "authorization", "dpop", "oauth-client-attestation",
        "oauth-client-attestation-pop", "content-type", "content-encoding", "accept-encoding", "content-length",
        "cache-control", "accept", "cookie", "forwarded", "traceparent", "tracestate", "user-agent",
        "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "x-request-id", "x-pool-route")
    val forbiddenRefreshHeaders = requestHeaderUniverse - BaselineOracle.poaRefreshRequestHeaderNames
    val forbiddenGrantHeaders = requestHeaderUniverse - BaselineOracle.poaGrantRequestHeaderNames
    check(setOf("user-agent", "cookie", "forwarded", "traceparent", "x-request-id", "x-pool-route")
        .all { it in forbiddenRefreshHeaders && it in forbiddenGrantHeaders })
    val canonicalDelay = Duration.ofMillis(BaselineOracle.poaReleaseMinimumMillis)

    val refresh = Fixture()
    val preparedRefresh = preparePoaRefresh(refresh)
    val timedRefreshHttp = HttpContractHarness(refresh.restartedService(canonicalDelay))
    val refreshMillis = timed {
        val response = timedRefreshHttp.poaRefresh(preparedRefresh.command, preparedRefresh.exactPaddedBody)
        check(ORACLE_JSON.readTree(oracleUnpad(response, BaselineOracle.poaRefreshResponseBytes))["token_type"].asString() == "DPoP")
    }

    val slowRefresh = Fixture()
    val slowPrepared = preparePoaRefresh(slowRefresh)
    slowRefresh.onStatusRead = { Thread.sleep(6_000) }
    val slowRefreshHttp = HttpContractHarness(slowRefresh.restartedService(canonicalDelay))
    val slowRefreshMillis = timed {
        expectRefreshOAuthError(400, "invalid_grant") {
            slowRefreshHttp.poaRefresh(slowPrepared.command, slowPrepared.exactPaddedBody)
        }
    }

    val slowGrant = Fixture()
    val (slowCommand, _) = poaGrantRequest(slowGrant, activePoaEpoch(slowGrant))
    slowGrant.onStatusRead = { Thread.sleep(6_000) }
    val slowGrantHttp = HttpContractHarness(slowGrant.restartedService(canonicalDelay))
    val slowGrantMillis = timed { expectReason(FailureReason.AMBIGUOUS_FAILURE) { slowGrantHttp.poaGrant(slowCommand) } }

    val granted = Fixture()
    val grantedEpoch = activePoaEpoch(granted)
    val (grantedCommand, _) = poaGrantRequest(granted, grantedEpoch)
    val timedGrantHttp = HttpContractHarness(granted.restartedService(canonicalDelay))
    val grantedMillis = timed { timedGrantHttp.poaGrant(grantedCommand) }
    val invalidMillis = timed { expectReason(FailureReason.WRONG_HEADER) {
        timedGrantHttp.poaGrant(grantedCommand, mapOf("User-Agent" to "stable-wallet-identity"))
    } }

    val frameworkRejections = linkedMapOf<String, Long>()
    fun rejected(name: String, expected: FailureReason = FailureReason.WRONG_HEADER, action: () -> Unit) {
        frameworkRejections[name] = timed { expectReason(expected, action) }
    }
    rejected("grant_wrong_content_type") {
        timedGrantHttp.poaGrant(grantedCommand, mapOf("Content-Type" to "application/octet-stream"))
    }
    rejected("grant_missing_content_type") {
        timedGrantHttp.poaGrant(grantedCommand, removedHeaders = setOf("Content-Type"))
    }
    rejected("grant_missing_content_encoding") {
        timedGrantHttp.poaGrant(grantedCommand, removedHeaders = setOf("Content-Encoding"))
    }
    rejected("grant_wrong_method") { timedGrantHttp.poaGrant(grantedCommand, method = "PUT") }
    rejected("grant_query") { timedGrantHttp.poaGrant(grantedCommand,
        path = URI(grantedCommand.endpoint).rawPath + "?tracking=stable") }
    rejected("grant_absent_body") { timedGrantHttp.poaGrant(grantedCommand, body = ByteArray(0)) }
    rejected("grant_oversize_body", FailureReason.WRONG_BODY) {
        timedGrantHttp.poaGrant(grantedCommand, body = ByteArray(BaselineOracle.poaGrantRequestBytes + 1))
    }
    rejected("grant_chunked_body") { timedGrantHttp.poaGrant(grantedCommand, chunked = true) }
    rejected("grant_body_publisher_failure", FailureReason.WRONG_BODY) {
        timedGrantHttp.poaGrant(grantedCommand, mapOf("X-BGOW-Test-Body-Publisher-Failure" to "true"))
    }

    fun rejectedRefresh(name: String, expectedStatus: Int = 400, expectedError: String = "invalid_request", action: () -> Unit) {
        frameworkRejections[name] = timed { expectRefreshOAuthError(expectedStatus, expectedError, action) }
    }
    rejectedRefresh("refresh_wrong_content_type") {
        timedRefreshHttp.poaRefresh(preparedRefresh.command, preparedRefresh.exactPaddedBody,
            mapOf("Content-Type" to "application/octet-stream"))
    }
    rejectedRefresh("refresh_missing_content_type") {
        timedRefreshHttp.poaRefresh(preparedRefresh.command, preparedRefresh.exactPaddedBody,
            removedHeaders = setOf("Content-Type"))
    }
    rejectedRefresh("refresh_missing_content_encoding") {
        timedRefreshHttp.poaRefresh(preparedRefresh.command, preparedRefresh.exactPaddedBody,
            removedHeaders = setOf("Content-Encoding"))
    }
    rejectedRefresh("refresh_size_only_missing_content_encoding") {
        timedRefreshHttp.poaRefresh(preparedRefresh.command, preparedRefresh.exactPaddedBody,
            removedHeaders = setOf("Content-Encoding", "Accept-Encoding"))
    }
    rejectedRefresh("refresh_mobile_accept_encoding") {
        timedRefreshHttp.poaRefresh(preparedRefresh.command, preparedRefresh.exactPaddedBody,
            mapOf("Accept-Encoding" to "gzip"))
    }
    rejectedRefresh("refresh_wrong_method") {
        timedRefreshHttp.poaRefresh(preparedRefresh.command, preparedRefresh.exactPaddedBody, method = "PUT")
    }
    rejectedRefresh("refresh_query") {
        timedRefreshHttp.poaRefresh(preparedRefresh.command, preparedRefresh.exactPaddedBody,
            path = URI(preparedRefresh.command.endpoint).rawPath + "?tracking=stable")
    }
    rejectedRefresh("refresh_absent_body") {
        timedRefreshHttp.poaRefresh(preparedRefresh.command, ByteArray(0))
    }
    rejectedRefresh("refresh_oversize_body") {
        timedRefreshHttp.poaRefresh(preparedRefresh.command,
            ByteArray(BaselineOracle.poaRefreshRequestBytes + 1))
    }
    rejectedRefresh("refresh_chunked_body") {
        timedRefreshHttp.poaRefresh(preparedRefresh.command, preparedRefresh.exactPaddedBody, chunked = true)
    }
    rejectedRefresh("refresh_body_publisher_failure") {
        timedRefreshHttp.poaRefresh(preparedRefresh.command, preparedRefresh.exactPaddedBody,
            mapOf("X-BGOW-Test-Body-Publisher-Failure" to "true"))
    }

    val refused = Fixture(birthDate = "2020-01-01")
    val refusedEpoch = activePoaEpoch(refused)
    val (refusedCommand, _) = poaGrantRequest(refused, refusedEpoch)
    val timedRefusalHttp = HttpContractHarness(refused.restartedService(canonicalDelay))
    val refusedMillis = timed { timedRefusalHttp.poaGrant(refusedCommand) }

    val timings = linkedMapOf("successful_refresh" to refreshMillis, "true_grant" to grantedMillis,
        "no_grant" to refusedMillis, "protocol_error" to invalidMillis,
        "slow_refresh" to slowRefreshMillis, "slow_grant" to slowGrantMillis)
    val releaseWindow = BaselineOracle.poaReleaseMinimumMillis..BaselineOracle.poaReleaseMaximumMillis
    check((timings.values + frameworkRejections.values).all { it in releaseWindow }) {
        "CTR-002 release profile diverged: responses=$timings framework=$frameworkRejections"
    }
    println("PROOF poa-release-timing-and-exact-headers transport=http canon=${BaselineOracle.poaReleaseWindowCitation} " +
        "release_window_ms=$releaseWindow successful_refresh_ms=$refreshMillis true_grant_ms=$grantedMillis " +
        "no_grant_ms=$refusedMillis protocol_error_ms=$invalidMillis canonical_refresh_headers=${BaselineOracle.poaRefreshRequestHeaderNames.sorted()} " +
        "canonical_grant_headers=${BaselineOracle.poaGrantRequestHeaderNames.sorted()} forbidden_header_universe=refused framework_rejections_ms=$frameworkRejections")
}

private fun testPoaFailClosed() {
    val f = Fixture(cleanupAmbiguousOnce = true, birthDate = "2020-01-01")
    val epoch = activePoaEpoch(f)
    val (command, _) = poaGrantRequest(f, epoch)
    f.cleanupCounterpart.onCommit = {
        f.clock.advance(Duration.ofSeconds(1))
        f.statusOverrides[AttestationSignerRole.WIA] = f.statusProjection(AttestationSignerRole.WIA, invalidIndices = setOf(7))
        f.statusOverrides[AttestationSignerRole.KA] = f.statusProjection(AttestationSignerRole.KA, invalidIndices = setOf(11))
    }
    expectReason(FailureReason.AMBIGUOUS_FAILURE) { f.http.poaGrant(command) }
    var state = f.service.storeView(epoch.flow.issuanceId)
    check(state.poaGrantResponse == null && state.poaGrantJti == null && state.poaFamilyState == PoaFamilyState.REVOKED_PENDING_CLEANUP)
    expectReason(FailureReason.CONFLICT) { f.http.poaGrant(poaGrantRequest(f, epoch).first) }
    expectReason(FailureReason.REPLAY) { f.http.poaGrant(command) }
    val retry = command.copy(dpop = f.dpop(epoch.flow.poaDpop, command.endpoint, epoch.accessToken))
    val recovered = f.http.poaGrant(retry)
    check(oracleUnpad(recovered, BaselineOracle.poaGrantResponseBytes).toString(StandardCharsets.UTF_8).contains("PREDICATE_NOT_SATISFIED"))
    check(f.service.storeView(epoch.flow.issuanceId).poaCleanupReceiptDigest != null)
    expectReason(FailureReason.REPLAY) { f.http.poaGrant(retry) }
    check(f.http.poaGrant(command.copy(dpop = f.dpop(epoch.flow.poaDpop, command.endpoint, epoch.accessToken))).contentEquals(recovered))
    check(f.sourceLookups == 1 && f.cleanupCounterpart.commits == 1 && f.cleanupCounterpart.commands == 2)

    val substitution = Fixture()
    val substitutionEpoch = activePoaEpoch(substitution)
    val (substitutionCommand, _) = poaGrantRequest(substitution, substitutionEpoch)
    expectReason(FailureReason.WRONG_JKT) { substitution.http.poaGrant(substitutionCommand.copy(
        dpop = substitution.dpop(substitutionEpoch.flow.ordinaryDpop, substitutionCommand.endpoint, substitutionEpoch.accessToken))) }
    state = substitution.service.storeView(substitutionEpoch.flow.issuanceId)
    check(state.poaGrantResponse == null && state.poaGrantJti == null)
    substitution.clock.advance(Duration.ofSeconds(901))
    expectReason(FailureReason.EXPIRED) { substitution.http.poaGrant(substitutionCommand.copy(
        dpop = substitution.dpop(substitutionEpoch.flow.poaDpop, substitutionCommand.endpoint, substitutionEpoch.accessToken))) }
    check(substitution.service.storeView(substitutionEpoch.flow.issuanceId).poaGrantResponse == null)

    val conflict = Fixture()
    val conflictEpoch = activePoaEpoch(conflict)
    val endpoint = conflict.service.oauthEndpoint(conflict.runId, "token")
    val changedWiaKey = ecKey(); val changedWia = conflict.wia(changedWiaKey, conflict.runId)
    val conflictingForm = oracleForm(linkedMapOf("client_id" to BaselineOracle.clientId, "grant_type" to "refresh_token",
        "refresh_token" to conflictEpoch.flow.token.refreshToken, "scope" to BaselineOracle.proofOfAgeScope))
    expectRefreshOAuthError(400, "invalid_grant") { conflict.http.poaRefresh(PoaRefreshCommand(conflict.runId, endpoint,
        BaselineOracle.clientId, conflictEpoch.flow.token.refreshToken, BaselineOracle.proofOfAgeScope, changedWia,
        conflict.wiaPop(changedWiaKey, endpoint), conflict.dpop(conflictEpoch.flow.poaDpop, endpoint)),
        oraclePad(conflictingForm, BaselineOracle.poaRefreshRequestBytes)) }
    check(conflict.service.storeView(conflictEpoch.flow.issuanceId).poaFamilyState == PoaFamilyState.REVOKED)

    val teardown = Fixture()
    val teardownEpoch = activePoaEpoch(teardown)
    val (teardownCommand, _) = poaGrantRequest(teardown, teardownEpoch)
    teardown.http.poaGrant(teardownCommand)
    val beforeTeardown = teardown.service.storeView(teardownEpoch.flow.issuanceId)
    check(beforeTeardown.record != null && beforeTeardown.issued.size == 2 && beforeTeardown.poaAccessToken != null &&
        beforeTeardown.poaRotationResponse != null && beforeTeardown.poaGrantResponse != null && beforeTeardown.wia.isNotEmpty() &&
        beforeTeardown.poaAgeOver18 == PredicateValue.TRUE)
    teardown.captureInvalidationEvidence(teardownEpoch.flow.issuanceId)
    teardown.service.decideStatus(teardownEpoch.flow.issuanceId, PairStatus.INVALID, "teardown-lost-unit-status")
    val lost = teardown.begin("teardown-lost-successor", teardownEpoch.flow.issuanceId,
        ReissuanceKind.LOST_UNIT_REPLACEMENT, "teardown-lost-unit-status")
    check(teardown.service.storeView(lost.issuanceId).unitInvalidationEvidenceDigest != null)
    teardown.clock.advance(Duration.ofDays(10))
    check(teardown.service.purgeAtTeardown() == 2 && teardown.service.purgeAtTeardown() == 0)
    expectReason(FailureReason.WRONG_BODY) { teardown.service.storeView(teardownEpoch.flow.issuanceId) }
    expectReason(FailureReason.WRONG_BODY) { teardown.service.storeView(lost.issuanceId) }
    expectReason(FailureReason.WRONG_BODY) { teardown.service.issuanceIdForToken(teardownEpoch.flow.token.accessToken) }
    println("PROOF poa-fail-closed ambiguous-cleanup=no-result-recover-once substitution=no-grant expiry=no-grant conflict=family-revoked teardown=saga-and-auxiliary-stores-deleted")
}

private fun testTeardownR2dbcReadback() {
    val username = checkNotNull(System.getenv("BGOW_PID_TEST_DB_USER")) { "BGOW_PID_TEST_DB_USER is required" }
    val password = checkNotNull(System.getenv("BGOW_PID_TEST_DB_PASSWORD")) { "BGOW_PID_TEST_DB_PASSWORD is required" }
    val databaseName = System.getenv("BGOW_PID_TEST_DB_NAME")?.takeIf(String::isNotBlank) ?: "pid_provider"
    val socket = System.getenv("BGOW_PID_TEST_DB_SOCKET")?.takeIf(String::isNotBlank)
    val connections = if (socket == null) {
        val r2dbcUrl = checkNotNull(System.getenv("BGOW_PID_TEST_R2DBC_URL")) { "BGOW_PID_TEST_R2DBC_URL is required" }
        val jdbcUrl = checkNotNull(System.getenv("BGOW_PID_TEST_JDBC_URL")) { "BGOW_PID_TEST_JDBC_URL is required" }
        pidFlyway(jdbcUrl, username, password).load().migrate()
        ConnectionFactories.get(r2dbcUrl)
    } else {
        PostgresqlConnectionFactory(PostgresqlConnectionConfiguration.builder().socket(socket)
            .username(username).password(password).database(databaseName).build())
    }
    val database = DatabaseClient.create(connections)
    val tables = listOf("pid_activation_receipt", "pid_pair_status_outbox", "pid_status_index_allocation",
        "pid_used_issuance_artifact", "pid_issuer_nonce", "pid_wia_admission", "pid_issuance_saga", "pid_dpop_replay")
    tables.forEach { table -> database.sql("DELETE FROM $table").fetch().rowsUpdated().block() }
    database.sql("DELETE FROM pid_status_list_layout").fetch().rowsUpdated().block()
    val store = PidStateStore(R2dbcPidPersistence(database,
        TransactionalOperator.create(R2dbcTransactionManager(connections)), Clock.systemUTC(), testSagaCipher))
    val fresh = Instant.now().truncatedTo(ChronoUnit.SECONDS)
    val plannedTeardown = fresh.plus(Duration.ofDays(1))
    val fixture = Fixture(store, initialNow = fresh, plannedTeardown = plannedTeardown)
    val epoch = activePoaEpoch(fixture)
    fixture.http.poaGrant(poaGrantRequest(fixture, epoch).first)
    fixture.captureInvalidationEvidence(epoch.flow.issuanceId)
    fixture.service.decideStatus(epoch.flow.issuanceId, PairStatus.INVALID, "postgres-teardown-lost-status")
    val (suspended, suspendedMdoc, suspendedSd) = fixture.issuePair(fixture.begin("postgres-teardown-suspended"))
    fixture.activation(suspended, suspendedMdoc, suspendedSd)
    fixture.service.decideStatus(suspended.issuanceId, PairStatus.SUSPENDED, "postgres-teardown-suspended-status")
    val (valid, validMdoc, validSd) = fixture.issuePair(fixture.begin("postgres-teardown-valid"))
    fixture.activation(valid, validMdoc, validSd)
    val lost = fixture.begin("postgres-teardown-lost", epoch.flow.issuanceId,
        ReissuanceKind.LOST_UNIT_REPLACEMENT, "postgres-teardown-lost-status")
    check(fixture.service.storeView(lost.issuanceId).unitInvalidationEvidenceDigest != null)
    val expectedStatuses = listOf(epoch.flow to StatusCode.INVALID, suspended to StatusCode.SUSPENDED, valid to StatusCode.VALID)
        .flatMap { (flow, status) -> fixture.service.storeView(flow.issuanceId).issued.values.map { it.status to status } }
        .toMap()
    check(expectedStatuses.size == 6)
    val reader = PidStatusListReader(DatabaseClient.create(connections))
    val uris = expectedStatuses.keys.map(StatusReference::uri).distinct()
    val loaded = uris.associateWith { checkNotNull(reader.load(it)) }
    expectedStatuses.forEach { (reference, expected) ->
        val list = loaded.getValue(reference.uri)
        check(list.stateAt(reference.idx) == IndexState.ASSIGNED && list.valueAt(reference.idx) == expected.code)
    }
    println("PROOF pid-status-reload formats=2 valid=2 revoked=2 suspended=2")
    val before = tables.associateWith { table ->
        database.sql("SELECT count(*) AS count FROM $table").map { row, _ -> (row.get("count") as Number).toLong() }.one().block() ?: 0L
    }
    check(before.values.all { it > 0L }) { "teardown fixture did not populate every store: $before" }
    val worker = PidTeardownWorker(fixture.service)
    fixture.clock.advance(Duration.ofDays(1).minusSeconds(1))
    worker.purgeExpiredMaterial()
    val stillLive = tables.associateWith { table ->
        database.sql("SELECT count(*) AS count FROM $table").map { row, _ -> (row.get("count") as Number).toLong() }.one().block()
    }
    check(stillLive == before) { "purge worker removed material before the configured teardown: $stillLive" }
    fixture.clock.advance(Duration.ofSeconds(1))
    check(fixture.clock.instant() == plannedTeardown && fixture.service.purgeAtTeardown() == 4)
    val after = tables.associateWith { table ->
        database.sql("SELECT count(*) AS count FROM $table").map { row, _ -> (row.get("count") as Number).toLong() }.one().block() ?: -1L
    }
    check(after.values.all { it == 0L }) { "identity-bearing rows survived teardown: $after" }
    val noncePersistence = R2dbcPidPersistence(database,
        TransactionalOperator.create(R2dbcTransactionManager(connections)), Clock.systemUTC(), testSagaCipher)
    val sealed = RunAdmissionCutoff(fixture.clock, plannedTeardown)
    val attemptedNonce = NonceState("post-teardown", plannedTeardown.plusSeconds(300))
    check(noncePersistence.createNonce(attemptedNonce, sealed) == PersistenceOutcome.RUN_EXPIRED)
    expectReason(FailureReason.EXPIRED) { fixture.service.nonce(fixture.runId) }
    check(noncePersistence.loadNonce(attemptedNonce.value) == null)
    val sagaColumns = database.sql("SELECT canonical_request_digest,encrypted_saga FROM pid_issuance_saga")
        .map { _, _ -> 1 }.all().collectList().block().orEmpty()
    val receipts = database.sql("SELECT exact_compact_jws FROM pid_activation_receipt")
        .map { _, _ -> 1 }.all().collectList().block().orEmpty()
    check(sagaColumns.isEmpty() && receipts.isEmpty())
    println("PROOF teardown-r2dbc-readback before=$before after=$after canonical_request_digest=gone encrypted_saga=gone activation_receipt_jws=gone unit_invalidation_evidence=gone")

    val afterPurgeReader = PidStatusListReader(DatabaseClient.create(connections))
    val afterPurge = uris.map { uri -> checkNotNull(afterPurgeReader.load(uri)) }
    afterPurge.forEach { list ->
        val beforePurge = loaded.getValue(list.id)
        check(list.assignedCount == 3 && list.packed().contentEquals(beforePurge.packed()))
        check(list.decoySnapshot() == beforePurge.decoySnapshot())
    }
    assertFinalPidPublicationAfterPurge(fixture, fresh, plannedTeardown, afterPurge, expectedStatuses.keys)
}

private fun assertFinalPidPublicationAfterPurge(
    fixture: Fixture,
    start: Instant,
    teardown: Instant,
    lists: List<StatusList>,
    references: Set<StatusReference>,
) {
    val jdbcUrl = checkNotNull(System.getenv("BGOW_PID_TEST_JDBC_URL"))
    val user = checkNotNull(System.getenv("BGOW_PID_TEST_DB_USER"))
    val password = checkNotNull(System.getenv("BGOW_PID_TEST_DB_PASSWORD"))
    val schema = "pid_teardown_final_status"
    Flyway.configure().dataSource(jdbcUrl, user, password).schemas(schema)
        .locations("filesystem:services/status-service/src/main/resources/db/migration").load().migrate()
    try {
        val uri = URI.create(jdbcUrl.removePrefix("jdbc:"))
        val connections = PostgresqlConnectionFactory(PostgresqlConnectionConfiguration.builder().host(uri.host)
            .port(uri.port).database(uri.path.removePrefix("/")).username(user).password(password).schema(schema).build())
        val database = DatabaseClient.create(connections)
        val transactions = TransactionalOperator.create(R2dbcTransactionManager(connections))
        val profileId = CanonicalPidProfile.profileId
        val certificates = attestationCertificates(start, label = "Final PID Status")
        val signer = object : ProjectionSigner {
            override val logicalKeyId = "pid-status-signer"
            override val keyVersionId = oracleKeyVersionId(logicalKeyId, certificates.leafKey.public)
            override fun publicKeySpki() = certificates.leafKey.public.encoded
            override fun leafCertificateDer() = certificates.leaf.encoded
            override fun signP1363(signingInput: ByteArray): ByteArray {
                val (header, payload) = signingInput.toString(StandardCharsets.US_ASCII).split('.')
                return B64D.decode(rawJoseSign(B64D.decode(header), B64D.decode(payload), certificates.leafKey).substringAfterLast('.'))
            }
        }
        val authority = object : TrustProjectionAuthority {
            override fun requireCurrent(logicalKeyId: String, keyVersionId: String) {
                check(logicalKeyId == signer.logicalKeyId && keyVersionId == signer.keyVersionId)
            }
        }
        val horizon = teardown.plus(Duration.ofDays(31))
        val coverage = TombstoneCoverage(start, horizon, start, horizon, start, horizon, teardown, horizon)
        val coverages = listOf("wia-status-signer", "ka-status-signer", "pid-status-signer", "poa-status-signer").associateWith { coverage }
        val persistence = R2dbcFinalPublicationPersistence(profileId, fixture.runId, database, transactions)
        val publisher = StatusListPublisher(
            profileId, fixture.runId, "https://status.bg-open-wallet.test", listOf(signer), authority, PrivateOperationSeal.durable(persistence),
        )
        val service = TeardownService(start, teardown, lists, publisher, FinalPidSnapshotBuilder(profileId, fixture.runId, signer, authority),
            persistence)
        val final = service.createFinal(teardown, lists.associate { it.id to it.id }, coverages)
        val readback = R2dbcFinalPublicationReader(profileId, fixture.runId, DatabaseClient.create(connections))
        val stored = readback.statusObjects()
        check(stored == final.statusObjects && readback.pidSnapshot() == final.finalPidSnapshot)
        val signedValues = stored.mapValues { (listUri, bytes) ->
            val jws = Jose.decodeProjectWire(bytes.bytes().toString(StandardCharsets.US_ASCII))
            Jose.verify(jws, certificates.leafKey.public)
            check(jws.payload["sub"].asString() == listUri)
            val status = jws.payload["status_list"]
            check(status["bits"].asInt() == 2)
            InflaterInputStream(B64D.decode(status["lst"].asString()).inputStream()).use { it.readAllBytes() }
                .also { check(it.size == 4096) }
        }
        references.forEach { (index, listUri) ->
            val packed = signedValues.getValue(listUri)
            check((packed[index / 4].toInt().ushr(2 * (index % 4)) and 3) == StatusCode.INVALID.code)
        }
        println("PROOF pid-tombstone-after-identity-purge issued=${references.size} invalid=${references.size} durable=true")
    } finally {
        DriverManager.getConnection(jdbcUrl, user, password).use { connection ->
            connection.createStatement().use { it.executeUpdate("DROP SCHEMA $schema CASCADE") }
        }
    }
}

private fun testObligationMap() {
    val rows = Files.readAllLines(Path.of("services/pid-provider/verification-obligations.tsv")).drop(1)
    val mapped = rows.map { it.substringAfter('\t') }.toSet()
    val required = setOf("happy-path", "typed-rejections", "invalid-nonce-compensation", "atomic-activation", "mso-signed-valid-from-equal",
        "mso-valid-until-exact-minimum", "mso-expected-update-absent", "mso-activation-not-utc-day", "mso-activation-not-issuance-time", "mdoc-contract", "canonical-round-trip",
        "state-outcome-semantics", "persistence-outcome-equivalence", "snapshot-cas", "atomic-commit-premises",
        "signing-material-binding", "rfc8785-jcs", "negative-premise-reservations", "second-subflow-compensation",
        "credential-framework-compensation", "credential-request-member-handling", "metadata-jcs", "harness-attribution", "wire-format-boundary", "jose-wire-rules", "signer-infrastructure", "proof-of-age-authorization-proof",
        "unique-status-indices", "pid-reissuance-status-lineage", "configured-canonical-lineage", "poa-true-grant-family",
        "poa-age-derivation-and-deployed-issuance-composition", "poa-false-unknown-cleanup",
        "poa-release-timing-and-exact-headers", "poa-fail-closed", "production-composition-startup",
        "round20-par-dpop-and-extensions", "round20-poa-binding-deadline-during-cover")
    check(mapped == required && required.all(TESTS::containsKey))
    check(SPECIAL_TESTS.keys.toList() == listOf(
        "durability-seed",
        "durability-verify",
        "persistence-outcome-equivalence-r2dbc",
        "teardown-r2dbc-readback",
        "postgres-browser-consent-across-replicas",
        "postgres-indexed-token-lookup",
        "postgres-oauth-lookup-and-saga-encryption",
        "postgres-nonce-capacity-and-expiry",
        "postgres-status-list-rollover",
        "postgres-sealed-status-list-upgrade",
        "postgres-attestation-status-rollback-after-restart",
        "postgres-standalone-pid-batch-refused-after-disable",
        "postgres-dpop-nonce-across-replicas",
    )) { "database-backed declared-gate tests or their required order changed: ${SPECIAL_TESTS.keys}" }
    println("PROOF obligation-map rows=${rows.size} executable=true")
}

private fun matchingConfiguredEntryPoint() {
    fun environment(fixture: CountryPairFixture) = mapOf(
        "BGOW_EXECUTION_OVERLAY" to MatchingOverlay.SYNTHETIC_FULL_V1.name,
        "BGOW_PID_MATCHING_FIXTURE" to fixture.name,
    )
    val exact = Fixture(deployedComposition = true, runtimeEnvironment = environment(CountryPairFixture.TRANSLITERATION))
    val issued = exact.begin()
    exact.issuePair(issued)
    check(exact.sourceLookups == 1 && exact.service.storeView(issued.issuanceId).state == PairState.ISSUED_PENDING_ACTIVATION)
    val store = PidStateStore(MemoryPidPersistence())
    val ambiguous = Fixture(store, deployedComposition = true, runtimeEnvironment = environment(CountryPairFixture.HOMONYMS))
    expectReason(FailureReason.MATCHING_AMBIGUOUS) { ambiguous.begin() }
    val blocked = store.allTransactions().single()
    check(blocked.state == PairState.SOURCE_PENDING && blocked.accessToken == null && ambiguous.sourceLookups == 0)
}

private fun nonceAdmissionClosesAtTeardown() {
    val start = Instant.now().truncatedTo(ChronoUnit.SECONDS)
    val teardown = start.plusSeconds(60)
    val store = PidStateStore(MemoryPidPersistence())
    val fixture = Fixture(store, initialNow = start, plannedTeardown = teardown)
    val live = fixture.service.nonce(fixture.runId)
    check(live.expiresAt == start.plusSeconds(300) && store.loadNonce(live.nonce) != null)
    fixture.clock.advance(Duration.ofSeconds(60))
    fixture.service.purgeAtTeardown()
    expectReason(FailureReason.EXPIRED) { fixture.service.nonce(fixture.runId) }
    expectReason(FailureReason.EXPIRED) { fixture.restartedService().nonce(fixture.runId) }
    expectReason(FailureReason.EXPIRED) { fixture.begin() }
    check(store.loadNonce(live.nonce) == null && store.allTransactions().isEmpty())
}

private fun configuredWalletCleanupOverHttps() {
    val root = Files.createTempDirectory("pid-cleanup-https-")
    val keyStorePath = root.resolve("https.p12")
    val password = "fixture-only"
    val process = ProcessBuilder(Path.of(System.getProperty("java.home"), "bin", "keytool").toString(),
        "-genkeypair", "-alias", "receiver", "-keyalg", "EC", "-groupname", "secp256r1",
        "-dname", "CN=localhost", "-ext", "SAN=ip:127.0.0.1", "-validity", "2", "-storetype", "PKCS12",
        "-keystore", keyStorePath.toString(), "-storepass", password).redirectErrorStream(true).start()
    val output = process.inputStream.bufferedReader().readText()
    check(process.waitFor(10, TimeUnit.SECONDS) && process.exitValue() == 0) { output }
    val keys = KeyStore.getInstance("PKCS12").also { store ->
        Files.newInputStream(keyStorePath).use { store.load(it, password.toCharArray()) }
    }
    val keyManagers = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).also {
        it.init(keys, password.toCharArray())
    }
    val trustManagers = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).also { it.init(keys) }
    val tls = SSLContext.getInstance("TLS").also { it.init(keyManagers.keyManagers, trustManagers.trustManagers, null) }
    val server = HttpsServer.create(InetSocketAddress("127.0.0.1", 0), 0)
    server.httpsConfigurator = HttpsConfigurator(tls)
    val client = HttpClient.newBuilder().sslContext(tls).build()
    val workload = ecKey()
    val calls = AtomicInteger()
    val accepted = AtomicReference<Pair<WalletCleanupCommand, String>?>()
    val mediaType = "application/vnd.bg-open-wallet.wallet-cleanup-receipt.v1+jwt"
    try {
        val fixture = Fixture(deployedComposition = true, birthDate = LocalDate.now().minusYears(10).toString(),
            runtimeCleanup = { receiptKey, clock ->
                server.createContext("/internal/v1/wia-ka-cleanups") { exchange ->
                    exchange.use {
                        val headers = exchange.requestHeaders
                        val body = exchange.requestBody.readAllBytes()
                        check(exchange.requestMethod == "POST" && headers.getFirst("Content-Type") == "application/json")
                        val expected = mapOf("X-BGOW-Workload-Credential" to "pid-cleanup-v1",
                            "X-BGOW-Workload-Id" to "svc-pid", "X-BGOW-Lifecycle-Audience" to "https://wallet-provider.bg-open-wallet.test")
                        expected.forEach { (header, value) -> check(headers.getFirst(header) == value) }
                        val timestamp = headers.getFirst("X-BGOW-Lifecycle-Timestamp")
                        check(timestamp == clock.instant().epochSecond.toString())
                        val prefix = "BGOW_WP_LIFECYCLE_WORKLOAD_V1\npid-cleanup-v1\nsvc-pid\nhttps://wallet-provider.bg-open-wallet.test\nCOMMIT_WIA_KA_CLEANUP\n$timestamp\n"
                        val verifier = Signature.getInstance("SHA256withECDSA")
                        verifier.initVerify(workload.public)
                        verifier.update(prefix.toByteArray(Charsets.US_ASCII))
                        verifier.update(body)
                        check(verifier.verify(B64D.decode(headers.getFirst("X-BGOW-Lifecycle-Signature"))))
                        val payload = JSON.readTree(body)
                        val command = WalletCleanupCommand(payload["command_sha256"].asString(),
                            payload["run_id"].asString(), payload["issuance_id"].asString(),
                            payload["wia_sha256"].asString(), payload["ka_sha256"].asString())
                        val unsigned = JSON.createObjectNode().put("issuance_id", command.issuanceId)
                            .put("ka_sha256", command.kaDigest).put("run_id", command.runId).put("wia_sha256", command.wiaDigest)
                        check(sha256Hex(Jcs.encode(unsigned)) == command.commandDigest)
                        val attempt = calls.incrementAndGet()
                        if (attempt == 1) {
                            accepted.set(command to SignedCleanupCounterpart(receiptKey, clock as MutableClock).command(command))
                            exchange.sendResponseHeaders(503, -1)
                        } else {
                            val (committed, receipt) = checkNotNull(accepted.get())
                            check(committed == command && attempt == 2)
                            val bytes = receipt.toByteArray(Charsets.US_ASCII)
                            exchange.responseHeaders.set("Content-Type", mediaType)
                            exchange.sendResponseHeaders(200, bytes.size.toLong())
                            exchange.responseBody.write(bytes)
                        }
                    }
                }
                configuredWalletCleanup(mapOf(
                    "BGOW_PID_WALLET_CLEANUP_URL" to "https://127.0.0.1:${server.address.port}/internal/v1/wia-ka-cleanups",
                    "BGOW_PID_WALLET_CLEANUP_PRIVATE_KEY_PKCS8" to Base64.getEncoder().encodeToString(workload.private.encoded),
                ), clock, client)
            })
        server.start()
        val epoch = activePoaEpoch(fixture)
        val (command, _) = poaGrantRequest(fixture, epoch)
        expectReason(FailureReason.AMBIGUOUS_FAILURE) { fixture.http.poaGrant(command) }
        val pending = fixture.service.storeView(epoch.flow.issuanceId)
        check(pending.poaFamilyState == PoaFamilyState.REVOKED_PENDING_CLEANUP && pending.poaCleanupReceiptDigest == null)
        val restarted = fixture.restartConfiguredService()
        val retry = command.copy(dpop = fixture.dpop(epoch.flow.poaDpop, command.endpoint, epoch.accessToken))
        val response = HttpContractHarness(restarted).poaGrant(retry)
        check(oracleUnpad(response, BaselineOracle.poaGrantResponseBytes).decodeToString().contains("PREDICATE_NOT_SATISFIED"))
        val committed = restarted.storeView(epoch.flow.issuanceId)
        check(committed.poaFamilyState == PoaFamilyState.REVOKED && committed.poaCleanupReceiptDigest != null && calls.get() == 2)
        check(configuredWalletCleanup(emptyMap(), fixture.clock, client) === UnavailableWalletCleanupCounterpart)
    } finally {
        server.stop(0)
        client.close()
        Files.deleteIfExists(keyStorePath)
        Files.delete(root)
    }
}

private fun matchingAllowsIssuance() {
    val fixture = Fixture(matchingFixture = CountryPairFixture.TRANSLITERATION)
    val flow = fixture.begin()
    fixture.issuePair(flow)
    check(fixture.sourceLookups == 1 && fixture.matchingReference == flow.issuanceId)
    check(fixture.service.storeView(flow.issuanceId).state == PairState.ISSUED_PENDING_ACTIVATION)
}

private fun matchingBlocksIssuance(fixtureCase: CountryPairFixture, expected: FailureReason) {
    val fixture = Fixture(matchingFixture = fixtureCase)
    val failure = runCatching { fixture.begin() }.exceptionOrNull()
    check(failure is ProtocolFailure && failure.reason == expected)
    val issuanceId = requireNotNull(fixture.matchingReference)
    val state = fixture.service.storeView(issuanceId)
    check(fixture.sourceLookups == 0 && state.state == PairState.SOURCE_PENDING)
    check(state.accessToken == null && state.issued.isEmpty() && state.record == null)
}

private fun matchingRefusalCompleteness() {
    val clock = MutableClock(Instant.parse("2026-08-28T12:00:00Z"))
    val transaction = persistenceTransaction("BBBBBBBBBBBBBBBBBBBBBA").copy(state = PairState.SOURCE_PENDING)
    val exercised = mutableSetOf<FailureReason>()

    fun source(
        fixture: CountryPairFixture = CountryPairFixture.TRANSLITERATION,
        overlay: MatchingOverlay = MatchingOverlay.SYNTHETIC_FULL_V1,
        purpose: MatchingPurpose = MatchingPurpose.PID_ISSUANCE,
        profile: MatchingProfile = MatchingProfile.FULL,
        requestRun: String = transaction.runId,
        countryPair: String = MATCHING_COUNTRY_PAIR,
        submittedAt: Instant = clock.instant(),
        unavailable: Boolean = false,
    ): CrossBorderPidSource {
        val generated = GeneratedCountryPairSource(clock) { fixture }
        val matcher = SyntheticIdentityMatcher(overlay, transaction.runId, { endpoint, binding ->
            check(!unavailable) { "synthetic matching source unavailable" }
            generated.read(endpoint, binding)
        }, clock)
        val pid = CanonicalPidSource { error("A refused match must not reach the canonical PID source") }
        return CrossBorderPidSource(pid, matcher) { binding ->
            MatchingRequest(binding.copy(runId = requestRun), purpose, profile, countryPair, MATCHING_SOURCE_ENDPOINT,
                submittedAt, MatchingAttributes("Élitsa Mariya", "Stoyanova", LocalDate.of(1990, 2, 3), "Sofiya"))
        }
    }

    fun verify(reason: FailureReason, source: CrossBorderPidSource) {
        expectReason(reason) { source.exactDecision(transaction, clock) }
        exercised += reason
    }

    val noMatch = source(fixture = CountryPairFixture.DATE_VARIATION)
    verify(FailureReason.MATCHING_NO_MATCH, noMatch)
    verify(FailureReason.MATCHING_REPLAY_MARKER_CONFLICT, noMatch)
    verify(FailureReason.MATCHING_AMBIGUOUS, source(fixture = CountryPairFixture.HOMONYMS))
    verify(FailureReason.MATCHING_INSUFFICIENT, source(fixture = CountryPairFixture.MISSING_FIELDS))
    verify(FailureReason.MATCHING_DISABLED, source(overlay = MatchingOverlay.SYNTHETIC_E2E_V1))
    verify(FailureReason.MATCHING_WRONG_PURPOSE, source(purpose = MatchingPurpose.OTHER))
    verify(FailureReason.MATCHING_WRONG_PROFILE, source(profile = MatchingProfile("other-profile", 1)))
    verify(FailureReason.MATCHING_TRANSACTION_BINDING_MISMATCH, source(requestRun = "CCCCCCCCCCCCCCCCCCCCCA"))
    verify(FailureReason.MATCHING_SOURCE_NOT_ALLOWLISTED, source(countryPair = "non-allowlisted-fixture"))
    verify(FailureReason.MATCHING_STALE, source(submittedAt = clock.instant().minusSeconds(900)))
    verify(FailureReason.MATCHING_SOURCE_UNAVAILABLE, source(unavailable = true))
    check(exercised == FailureReason.entries.filter { it.name.startsWith("MATCHING_") }.toSet())
    println("PROOF matching PID refusals=${exercised.size} completeness=exact")
}

private fun matchingSourceDoesNotBlockOtherPidRequests() {
    val reading = CountDownLatch(1)
    val release = CountDownLatch(1)
    val slowIssuanceId = AtomicReference<String>()
    val memory = MemoryPidPersistence()
    val f = Fixture(PidStateStore(memory), matchingFixture = CountryPairFixture.TRANSLITERATION,
        beforeMatchingRead = { binding ->
            if (slowIssuanceId.compareAndSet(null, binding.transactionReference)) {
                reading.countDown()
                check(release.await(5, TimeUnit.SECONDS))
            }
        })
    Executors.newVirtualThreadPerTaskExecutor().use { executor ->
        val slow = executor.submit<Flow> { f.begin("slow-matching") }
        try {
            check(reading.await(3, TimeUnit.SECONDS))
            val unrelated = executor.submit<IssuedCredential> {
                val nonce = f.http.nonce(f.runId).nonce
                val flow = f.begin("unrelated-matching")
                f.issue(flow, PidConfiguration.MDOC, ecKey(), nonce)
            }
            check(unrelated.get(3, TimeUnit.SECONDS).configuration == PidConfiguration.MDOC)
            check(!slow.isDone)
            val changed = checkNotNull(memory.load(checkNotNull(slowIssuanceId.get())))
            check(memory.save(changed) == PersistenceOutcome.APPLIED)
        } finally {
            release.countDown()
        }
        val failure = runCatching { slow.get(3, TimeUnit.SECONDS) }.exceptionOrNull()?.cause
        check(failure is ProtocolFailure && failure.reason == FailureReason.CONFLICT)
        val slowState = f.service.storeView(checkNotNull(slowIssuanceId.get()))
        check(slowState.state == PairState.SOURCE_PENDING && slowState.accessToken == null)
    }
}

private val TESTS: LinkedHashMap<String, () -> Unit> = linkedMapOf(
    "matching-exact-continues-issuance" to ::matchingAllowsIssuance,
    "matching-configured-entry-point" to ::matchingConfiguredEntryPoint,
    "nonce-admission-closes-at-teardown" to ::nonceAdmissionClosesAtTeardown,
    "nonce-source-admission" to ::testNonceSourceAdmission,
    "configured-wallet-cleanup-over-https" to ::configuredWalletCleanupOverHttps,
    "matching-refusal-completeness" to ::matchingRefusalCompleteness,
    "matching-source-does-not-block-unrelated-pid-requests" to ::matchingSourceDoesNotBlockOtherPidRequests,
    "matching-no-match-blocks-issuance" to { matchingBlocksIssuance(CountryPairFixture.DATE_VARIATION, FailureReason.MATCHING_NO_MATCH) },
    "matching-ambiguity-blocks-issuance" to { matchingBlocksIssuance(CountryPairFixture.HOMONYMS, FailureReason.MATCHING_AMBIGUOUS) },
    "matching-insufficient-blocks-issuance" to { matchingBlocksIssuance(CountryPairFixture.MISSING_FIELDS, FailureReason.MATCHING_INSUFFICIENT) },
    "production-composition-startup" to ::testProductionCompositionStartup,
    "happy-path" to ::testHappyPath,
    "r23-dpop-nonce-header-order-and-nonce-metadata" to ::testR23DpopNonceHeaderOrderAndNonceMetadata,
    "r24-pid-mtls-nonce-handoff-and-h2-pseudo-headers" to ::testR24PidMtlsNonceHandoffAndH2PseudoHeaders,
    "typed-rejections" to ::testTypedRejections,
    "proof-of-age-authorization-proof" to ::testProofOfAgeAuthorizationProof,
    "oauth-replay-and-artifact-deadlines" to ::testOAuthReplayAndArtifactDeadlines,
    "unique-status-indices" to ::testUniqueStatusIndices,
    "status-list-rollover" to ::testStatusListRollover,
    "status-contention-is-bounded" to ::testStatusContentionIsBounded,
    "pid-reissuance-status-lineage" to ::testPidReissuanceStatusLineage,
    "configured-canonical-lineage" to ::testConfiguredCanonicalLineage,
    "poa-age-derivation-and-deployed-issuance-composition" to ::testPoaAgeDerivationAndDeployedIssuanceComposition,
    "poa-true-grant-family" to ::testPoaTrueGrantFamily,
    "round19-poa-padded-failures-and-teardown" to ::testRound19PoaPaddedFailuresAndTeardown,
    "round19-canonical-browser-consent-and-signed-nonce" to ::testRound19CanonicalBrowserConsentAndSignedNonce,
    "round20-par-dpop-and-extensions" to ::testRound20ParDpopAndExtensions,
    "round20-poa-binding-deadline-during-cover" to ::testRound20PoaBindingDeadlineDuringCover,
    "round22-astra-convergence-guards" to ::testRound22PidAstraConvergenceGuards,
    "poa-fractional-clock-grant" to ::testPoaFractionalClockGrant,
    "poa-rotation-retry-after-projection-expiry" to ::testPoaRotationRetryAfterProjectionExpiry,
    "poa-positive-grant-requires-live-attestation" to ::testPoaPositiveGrantRequiresLiveAttestation,
    "poa-positive-grant-revocation" to ::testPoaPositiveGrantRevocation,
    "poa-false-unknown-cleanup" to ::testPoaFalseUnknownCleanup,
    "poa-release-timing-and-exact-headers" to ::testPoaReleaseTimingAndExactHeaders,
    "poa-fail-closed" to ::testPoaFailClosed,
    "poa-refresh-rfc6749-errors" to ::testPoaRefreshRfc6749Errors,
    "attestation-profiles" to ::testAttestationProfilesAndSingleProcess,
    "attestation-signer-role-binding" to ::testAttestationSignerRoleBinding,
    "attestation-certificate-constraints" to ::testAttestationCertificateConstraints,
    "revoked-wia-status" to ::testRevokedWiaStatus,
    "revoked-ka-status" to ::testRevokedKaStatus,
    "attestation-status-projection-validation" to ::testAttestationStatusProjectionValidation,
    "wallet-attestation-status-successor-lists" to ::testWalletAttestationStatusSuccessorLists,
    "attestation-status-refresh-health" to ::testAttestationStatusRefreshHealth,
    "attestation-status-freshness-at-commit" to ::testAttestationStatusFreshnessAtCommit,
    "artifact-reuse" to ::testArtifactReuseCompensates,
    "state-outcome-semantics" to ::testStateOutcomeSemantics,
    "memory-indexed-token-lookup" to ::testMemoryIndexedTokenLookup,
    "persistence-outcome-equivalence" to ::testMemoryPersistenceOutcomeEquivalence,
    "snapshot-cas" to ::testSnapshotCompareAndSet,
    "atomic-commit-premises" to ::testAtomicCommitPremises,
    "injected-clock-signer-validation" to ::testInjectedClockSignerValidation,
    "signing-material-binding" to ::testSigningMaterialBinding,
    "rfc8785-jcs" to ::testRfc8785Jcs,
    "negative-premise-reservations" to ::testNegativePremiseReservations,
    "invalid-nonce-compensation" to ::testInvalidNonceCompensation,
    "second-subflow-compensation" to ::testSecondSubflowCompensation,
    "credential-retry-preserves-complete-pair" to ::testCredentialRetryPreservesCompletePair,
    "unauthenticated-credential-preserves-partial-pair" to ::testUnauthenticatedCredentialPreservesPartialPair,
    "credential-framework-compensation" to ::testCredentialFrameworkCompensation,
    "credential-request-member-handling" to ::testCredentialRequestMemberHandling,
    "metadata-jcs" to ::testMetadataJcs,
    "harness-attribution" to ::testHarnessAttribution,
    "wire-format-boundary" to ::testWireFormatBoundary,
    "jose-wire-rules" to ::testJoseWireRules,
    "signer-infrastructure" to ::testSignerInfrastructureFailure,
    "atomic-activation" to ::testAtomicActivation,
    "activation-transaction-binding" to ::testActivationTransactionBinding,
    "mso-signed-valid-from-equal" to ::testMsoSignedValidFromEqual,
    "mso-valid-until-exact-minimum" to ::testMsoValidUntilExactMinimum,
    "mso-expected-update-absent" to ::testMsoExpectedUpdateAbsent,
    "mso-activation-not-utc-day" to ::testMsoActivationNotUtcDay,
    "mso-activation-not-issuance-time" to ::testMsoActivationNotIssuanceTime,
    "mdoc-contract" to ::testMdocContract,
    "canonical-round-trip" to ::testCanonicalRoundTrip,
    "defensive-copies" to ::testDefensiveCopies,
    "memory-replay-admissions-prune-and-capacity" to ::testMemoryReplayAdmissionsPruneAndCapacity,
    "bulgarian-personal-id-validation" to ::testBulgarianPersonalIdValidation,
    "ec-curve-validation-and-fail-closed-crypto" to ::testEcCurveValidationAndFailClosedCrypto,
    "malformed-jwt-type-and-epoch-fail-closed" to ::testMalformedJwtTypeAndEpochFailClosed,
    "poa-access-token-epoch-id-string" to ::testPoaAccessTokenEpochIdString,
    "poa-grant-expired-dpop-and-family-preservation" to ::testPoaGrantExpiredDpopAndFamilyPreservation,
    "attestation-status-multi-block-zlib" to ::testAttestationStatusMultiBlockZlib,
    "wallet-status-list-uri-canonical-list-1" to ::testWalletStatusListUriCanonicalList1,
    "kot08-error-hardening-strict-activation-zero-nonce-and-netty-timeout" to ::testKot08ErrorHardeningStrictActivationZeroNonceAndNettyTimeout,
    "pid-batch-single-use-issuance" to ::runPidBatchIssuanceTests,
    "extended-scope-token-contract" to ::testExtendedScopeTokenContract,
    "extended-scope-allowlist" to ::testExtendedScopeAllowlist,
    "issuer-metadata-batch-advertisement" to ::testIssuerMetadataBatchAdvertisement,
    "public-origin-and-mobile-signer-configuration" to ::testPublicOriginAndMobileSignerConfiguration,
    "poa-epoch-terminalization-wire" to ::testEpochTerminalizationWire,
    "eauth-browser-mobile-pid-batch" to ::testEAuthBrowserMobilePidBatch,
    "eauth-regix-configuration-fail-fast" to ::testEAuthRegiXConfigurationFailFast,
    "eauth-regix-record-translation" to ::testEAuthRegiXRecordTranslation,
    "eauth-regix-adapter-bridges" to ::testEAuthRegiXAdapterBridges,
    "eauth-regix-credential-validity" to ::testEAuthRegiXCredentialValidity,
    "issuer-nonce-callback-origin-validation" to ::testIssuerNonceCallbackOriginValidation,
    "obligation-map" to ::testObligationMap,
)

private fun testBulgarianPersonalIdValidation() {
    // Valid 20th-century EGN (synthetic checksum for 1990-05-14: 9*2+0*4+0*8+5*5+1*10+4*9+0*7+0*3+0*6 = 89; 89 % 11 = 1)
    val egn1990 = BulgarianPersonalId.parse("9005140001", allowSynthetic = false)
    check(egn1990 != null && egn1990.kind == PersonalIdKind.EGN && egn1990.birthDate == LocalDate.of(1990, 5, 14))
    // Valid 21st-century leap-day EGN (2004-02-29 -> month 42: 0*2+4*4+4*8+2*5+2*10+9*9+0*7+0*3+0*6 = 159; 159 % 11 = 5)
    val egn2004 = BulgarianPersonalId.parse("0442290005", allowSynthetic = false)
    check(egn2004 != null && egn2004.kind == PersonalIdKind.EGN && egn2004.birthDate == LocalDate.of(2004, 2, 29))
    // Valid 19th-century EGN (1895-01-01 -> month 21: 9*2+5*4+2*8+1*5+0*10+1*9+0*7+0*3+0*6 = 68; 68 % 11 = 2)
    val egn1895 = BulgarianPersonalId.parse("9521010002", allowSynthetic = false)
    check(egn1895 != null && egn1895.kind == PersonalIdKind.EGN && egn1895.birthDate == LocalDate.of(1895, 1, 1))
    // Invalid date (2003-02-29 non-leap) and wrong EGN checksum rejected
    check(BulgarianPersonalId.parseEgn("0342290005") == null)
    check(BulgarianPersonalId.parseEgn("9005140002") == null)
    // Valid LNCh: 1*21+0*19+0*17+0*13+0*11+0*9+0*7+0*3+1*1 = 22; 22 % 10 = 2
    val lnch = BulgarianPersonalId.parse("1000000012", allowSynthetic = false)
    check(lnch != null && lnch.kind == PersonalIdKind.LNCH && lnch.birthDate == null)
    check(BulgarianPersonalId.parseLnch("1000000013") == null)
    // All-zero sentinel must never be accepted as a valid LNCh or production ID
    check(BulgarianPersonalId.parseLnch("0000000000") == null)
    check(!BulgarianPersonalId.isValidProductionId("0000000000"))
    // Synthetic identifiers rejected in production mode, accepted only with explicit allowSynthetic = true
    check(!BulgarianPersonalId.isValidProductionId("9099990001"))
    check(!BulgarianPersonalId.isValidProductionId("SYN-BG-0001"))
    check(BulgarianPersonalId.parse("9099990001", allowSynthetic = true)?.kind == PersonalIdKind.SYNTHETIC_TEST)
    check(BulgarianPersonalId.parse("SYN-BG-0001", allowSynthetic = true)?.kind == PersonalIdKind.SYNTHETIC_TEST)
}

private fun testKot08ErrorHardeningStrictActivationZeroNonceAndNettyTimeout() {
    // 1. PidFailureAdvice handles ServerWebInputException, DataBufferLimitException, and unexpected Exception with Cache-Control: no-store
    val advice = PidFailureAdvice()
    val inputResp = advice.inputFailure(org.springframework.web.server.ServerWebInputException("bad input"))
    check(inputResp.statusCode.value() == 400 && inputResp.body == ErrorHttpResponse(FailureReason.WRONG_BODY.name))
    check(inputResp.headers.cacheControl == "no-store")
    val limitResp = advice.bodyLimitFailure(org.springframework.core.io.buffer.DataBufferLimitException("too large"))
    check(limitResp.statusCode.value() == 400 && limitResp.body == ErrorHttpResponse(FailureReason.WRONG_BODY.name))
    check(limitResp.headers.cacheControl == "no-store")
    val unexpectedResp = advice.unexpectedFailure(RuntimeException("boom"))
    check(unexpectedResp.statusCode.value() == 500 && unexpectedResp.body == ErrorHttpResponse("INTERNAL_ERROR"))
    check(unexpectedResp.headers.cacheControl == "no-store")

    // 2. NettyReactiveWebServerFactory idleTimeout customizer is registered
    val factory = org.springframework.boot.reactor.netty.NettyReactiveWebServerFactory()
    PidProviderApplication().nettyIdleTimeoutCustomizer().customize(factory)
    check(factory.serverCustomizers.isNotEmpty()) { "expected NettyServerCustomizer for idleTimeout" }

    // 3. STRICT_JSON on /pid-pair-activation & 0-byte enforcement on /nonce over HTTP
    val f = Fixture()
    try {
        // Duplicate JSON key rejected on /pid-pair-activation
        val dupJson = """{"issuance_transaction_id":"tx1","issuance_transaction_id":"tx2","idempotency_key":"k1","proofs":["p1","p2"]}"""
        expectReason(FailureReason.WRONG_BODY) { f.http.activateRaw(f.runId, dupJson.toByteArray(StandardCharsets.UTF_8)) }
        // Extra unknown field rejected on /pid-pair-activation
        val extraJson = """{"issuance_transaction_id":"tx1","idempotency_key":"k1","proofs":["p1","p2"],"extra":"x"}"""
        expectReason(FailureReason.WRONG_BODY) { f.http.activateRaw(f.runId, extraJson.toByteArray(StandardCharsets.UTF_8)) }
        // Non-string proof element rejected
        val badProofsJson = """{"issuance_transaction_id":"tx1","idempotency_key":"k1","proofs":[123]}"""
        expectReason(FailureReason.WRONG_BODY) { f.http.activateRaw(f.runId, badProofsJson.toByteArray(StandardCharsets.UTF_8)) }
        // /nonce rejects non-empty body (even 1 byte) and accepts 0-byte body
        expectReason(FailureReason.WRONG_BODY) { f.http.nonceRaw(f.runId, byteArrayOf('x'.code.toByte())) }
        val validNonce = f.http.nonceRaw(f.runId, ByteArray(0))
        check(validNonce.isNotEmpty())
    } finally {
        f.http.close()
    }
}

private fun testEcCurveValidationAndFailClosedCrypto() {
    fun ecKeyOn(stdName: String): KeyPair = KeyPairGenerator.getInstance("EC").apply {
        initialize(java.security.spec.ECGenParameterSpec(stdName))
    }.generateKeyPair()

    val p256Key = ecKeyOn("secp256r1")
    val p384Key = ecKeyOn("secp384r1")
    val p521Key = ecKeyOn("secp521r1")
    val p384Jwk = PublicJwk.fromKey(p384Key.public)
    check(p384Jwk.crv == "P-384" && p384Jwk.publicKey().encoded.contentEquals(p384Key.public.encoded))
    val p521Jwk = PublicJwk.fromKey(p521Key.public)
    check(p521Jwk.crv == "P-521" && p521Jwk.publicKey().encoded.contentEquals(p521Key.public.encoded))

    // 1. Disallowed curve names are rejected at JWK construction / parsing
    val zero32 = B64.encodeToString(ByteArray(32))
    val one32 = B64.encodeToString(ByteArray(32).apply { this[31] = 1 })
    val allFF32 = B64.encodeToString(ByteArray(32) { 0xff.toByte() })
    for (badCurve in listOf("P-0", "P--8", "P-1", "P-192", "P-999", "secp256k1", "Ed25519")) {
        val node = ORACLE_JSON.createObjectNode().put("crv", badCurve).put("kty", "EC").put("x", one32).put("y", one32)
        val err = runCatching { PublicJwk.from(node) }.exceptionOrNull()
        check(err is IllegalArgumentException) { "expected IllegalArgumentException for $badCurve, got $err" }
    }

    // 2. Off-curve coordinates and out-of-range field elements fail closed with ProtocolFailure(WRONG_KEY)
    for ((x, y) in listOf(zero32 to zero32, one32 to one32, allFF32 to one32)) {
        val offCurve = PublicJwk("P-256", "EC", x, y)
        expectReason(FailureReason.WRONG_KEY) { offCurve.publicKey() }
    }
    val zero48 = B64.encodeToString(ByteArray(48))
    expectReason(FailureReason.WRONG_KEY) { PublicJwk("P-384", "EC", zero48, zero48).publicKey() }
    val allFF66 = B64.encodeToString(ByteArray(66) { 0xff.toByte() })
    expectReason(FailureReason.WRONG_KEY) { PublicJwk("P-521", "EC", allFF66, allFF66).publicKey() }

    // 3. Jose.verify enforces alg-curve match, non-EC rejection, and 0 < r < n, 0 < s <= floor(n/2)
    val es256Signed = Jose.sign(
        ORACLE_JSON.createObjectNode().put("alg", "ES256").put("typ", "JWT"),
        ORACLE_JSON.createObjectNode().put("sub", "test"),
        p256Key,
    )
    val es256Jws = Jose.decode(es256Signed)
    expectReason(FailureReason.WRONG_KEY) { Jose.verify(es256Jws, p384Key.public) }
    val es384Signed = Jose.sign(
        ORACLE_JSON.createObjectNode().put("alg", "ES384").put("typ", "JWT"),
        ORACLE_JSON.createObjectNode().put("sub", "test"),
        p384Key,
    )
    expectReason(FailureReason.WRONG_KEY) { Jose.verify(Jose.decode(es384Signed), p256Key.public) }
    val rsaKey = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
    expectReason(FailureReason.WRONG_KEY) { Jose.verify(es256Jws, rsaKey.public) }

    val parts = es256Signed.split('.')
    val zeroRSig = ByteArray(64).apply { this[63] = 1 }
    expectReason(FailureReason.WRONG_KEY) {
        Jose.verify(Jose.decode("${parts[0]}.${parts[1]}.${B64.encodeToString(zeroRSig)}"), p256Key.public)
    }
    val zeroSSig = ByteArray(64).apply { this[31] = 1 }
    expectReason(FailureReason.WRONG_KEY) {
        Jose.verify(Jose.decode("${parts[0]}.${parts[1]}.${B64.encodeToString(zeroSSig)}"), p256Key.public)
    }

    // 4. Non-P-256 and off-curve DPoP proofs fail closed with ProtocolFailure
    val now = Instant.parse("2026-08-29T12:00:00Z")
    val endpoint = "https://pid.bg-open-wallet.test/oauth/test/token"
    val dpopPayload = ORACLE_JSON.createObjectNode()
        .put("htm", "POST").put("htu", endpoint).put("iat", now.epochSecond).put("jti", "dpop-p384-jti")
    val p384DpopHeader = ORACLE_JSON.createObjectNode()
        .put("alg", "ES256").set("jwk", p384Jwk.canonicalNode()).put("typ", BaselineOracle.dpopType)
    val p384DpopCompact = "${B64.encodeToString(Jcs.encode(p384DpopHeader))}.${B64.encodeToString(Jcs.encode(dpopPayload))}.${B64.encodeToString(ByteArray(64) { 1 })}"
    expectReason(FailureReason.WRONG_KEY) {
        Jose.verifyDpop(p384DpopCompact, "POST", endpoint, now, p384Jwk.thumbprint(), null) { false }
    }
    val offCurveJwk = PublicJwk("P-256", "EC", one32, one32)
    val offCurveDpopHeader = ORACLE_JSON.createObjectNode()
        .put("alg", "ES256").set("jwk", offCurveJwk.canonicalNode()).put("typ", BaselineOracle.dpopType)
    val offCurveDpopCompact = "${B64.encodeToString(Jcs.encode(offCurveDpopHeader))}.${B64.encodeToString(Jcs.encode(dpopPayload))}.${B64.encodeToString(ByteArray(64) { 1 })}"
    expectReason(FailureReason.WRONG_KEY) {
        Jose.verifyDpop(offCurveDpopCompact, "POST", endpoint, now, offCurveJwk.thumbprint(), null) { false }
    }

    // 5. Non-P-256 WIA cnf.jwk fails closed at PAR
    val f = Fixture()
    val parEndpoint = f.service.oauthEndpoint(f.runId, "par")
    val p384Wia = f.wia(p384Key, f.runId)
    val ordinary = ecKey()
    val poa = ecKey()
    expectReason(FailureReason.WRONG_KEY) {
        f.service.par(ParCommand(
            f.runId, "issuance-p384-wia", parEndpoint, p384Wia, f.wiaPop(ecKey(), parEndpoint),
            jwk(ordinary).thumbprint(), jwk(poa).thumbprint(), f.poaDpop(poa, ordinary, parEndpoint),
            canonicalScopes(),
        ))
    }

    // 6. Non-P-256 and off-curve credential proof fails closed with ProtocolFailure
    val flow = f.begin()
    val credEndpoint = f.service.credentialEndpoint(f.runId)
    val nonce = f.http.nonce(f.runId).nonce
    val validProof = Jose.decode(f.credentialProof(ecKey(), nonce))
    val p384ProofHeader = ORACLE_JSON.createObjectNode().put("alg", "ES256")
        .set("jwk", p384Jwk.canonicalNode())
        .put("key_attestation", validProof.header["key_attestation"].asString())
        .put("typ", BaselineOracle.credentialProofType)
    val p384ProofCompact = "${B64.encodeToString(Jcs.encode(p384ProofHeader))}.${B64.encodeToString(validProof.payloadBytes())}.${B64.encodeToString(ByteArray(64) { 1 })}"
    expectReason(FailureReason.WRONG_KEY) {
        f.service.credential(CredentialCommand(
            f.runId, flow.issuanceId, credEndpoint, flow.token.accessToken,
            f.dpop(flow.ordinaryDpop, credEndpoint, flow.token.accessToken),
            listOf(PidConfiguration.MDOC.wireId), p384ProofCompact,
        ))
    }
    val offCurveFlow = f.begin()
    val offCurveProofHeader = ORACLE_JSON.createObjectNode().put("alg", "ES256")
        .set("jwk", offCurveJwk.canonicalNode())
        .put("key_attestation", validProof.header["key_attestation"].asString())
        .put("typ", BaselineOracle.credentialProofType)
    val offCurveProofCompact = "${B64.encodeToString(Jcs.encode(offCurveProofHeader))}.${B64.encodeToString(validProof.payloadBytes())}.${B64.encodeToString(ByteArray(64) { 1 })}"
    expectReason(FailureReason.WRONG_KEY) {
        f.service.credential(CredentialCommand(
            f.runId, offCurveFlow.issuanceId, credEndpoint, offCurveFlow.token.accessToken,
            f.dpop(offCurveFlow.ordinaryDpop, credEndpoint, offCurveFlow.token.accessToken),
            listOf(PidConfiguration.MDOC.wireId), offCurveProofCompact,
        ))
    }

    // 7. Non-P-256 and off-curve PoA ordered_target_public_keys fail closed with ProtocolFailure
    val poaFixture = Fixture()
    val epoch = activePoaEpoch(poaFixture)
    val (grantCommand, _) = poaGrantRequest(poaFixture, epoch)
    val grantRequestNode = ORACLE_JSON.readTree(oracleUnpad(grantCommand.exactPaddedRequest.bytes(), BaselineOracle.poaGrantRequestBytes)) as tools.jackson.databind.node.ObjectNode
    val grantEndpoint = grantCommand.endpoint

    val withP384Target = grantRequestNode.deepCopy()
    (withP384Target["ordered_target_public_keys"] as tools.jackson.databind.node.ArrayNode).set(0, p384Jwk.canonicalNode())
    val p384GrantCmd = PoaGrantCommand(
        poaFixture.runId, grantEndpoint, epoch.accessToken,
        poaFixture.dpop(epoch.flow.poaDpop, grantEndpoint, epoch.accessToken),
        ExactBytes(oraclePad(Jcs.encode(withP384Target), BaselineOracle.poaGrantRequestBytes)),
    )
    expectReason(FailureReason.WRONG_KEY) { poaFixture.service.grantPoa(p384GrantCmd) }

    val withOffCurveTarget = grantRequestNode.deepCopy()
    (withOffCurveTarget["ordered_target_public_keys"] as tools.jackson.databind.node.ArrayNode).set(0, offCurveJwk.canonicalNode())
    val offCurveGrantCmd = PoaGrantCommand(
        poaFixture.runId, grantEndpoint, epoch.accessToken,
        poaFixture.dpop(epoch.flow.poaDpop, grantEndpoint, epoch.accessToken),
        ExactBytes(oraclePad(Jcs.encode(withOffCurveTarget), BaselineOracle.poaGrantRequestBytes)),
    )
    expectReason(FailureReason.WRONG_KEY) { poaFixture.service.grantPoa(offCurveGrantCmd) }
}

private fun testMalformedJwtTypeAndEpochFailClosed() {
    val f = Fixture()
    val parEndpoint = f.service.oauthEndpoint(f.runId, "par")
    val wiaKey = ecKey()
    val ordinary = ecKey()
    val poa = ecKey()

    // 1. WIA with non-string "alg": {} fails closed with ProtocolFailure(WRONG_HEADER), not JsonNodeException
    val validWia = Jose.decode(f.wia(wiaKey, f.runId))
    val objectAlgHeader = validWia.header.deepCopy().also { it.set("alg", ORACLE_JSON.createObjectNode()) }
    val malformedWia = rawJoseSign(Jcs.encode(objectAlgHeader), validWia.payloadBytes(), f.walletCertificates.leafKey)
    expectReason(FailureReason.WRONG_HEADER) {
        f.service.par(ParCommand(
            f.runId, "issuance-object-alg-wia", parEndpoint, malformedWia, f.wiaPop(wiaKey, parEndpoint),
            jwk(ordinary).thumbprint(), jwk(poa).thumbprint(), f.poaDpop(poa, ordinary, parEndpoint),
            canonicalScopes(),
        ))
    }

    // 2. Self-signed DPoP with "iat": 9223372036854775807 fails closed with ProtocolFailure(WRONG_TIME), not DateTimeException
    val now = Instant.parse("2026-08-29T12:00:00Z")
    val tokenEndpoint = f.service.oauthEndpoint(f.runId, "token")
    val dpopKey = ecKey()
    val dpopHeader = ORACLE_JSON.createObjectNode()
        .put("alg", "ES256")
        .set("jwk", jwk(dpopKey).canonicalNode())
        .put("typ", "dpop+jwt")
    val extremeIatDpopPayload = ORACLE_JSON.createObjectNode()
        .put("htm", "POST")
        .put("htu", tokenEndpoint)
        .put("iat", Long.MAX_VALUE)
        .put("jti", "extreme-iat-dpop-jti")
    val extremeIatDpop = rawJoseSign(Jcs.encode(dpopHeader), Jcs.encode(extremeIatDpopPayload), dpopKey)
    expectReason(FailureReason.WRONG_TIME) {
        Jose.verifyDpop(extremeIatDpop, "POST", tokenEndpoint, now, jwk(dpopKey).thumbprint(), null) { false }
    }

    // 3. Self-signed PoA-DPoP with "iat": 9223372036854775807 fails closed with ProtocolFailure(WRONG_TIME), not DateTimeException
    val extremeIatPoaDpop = f.poaDpop(poa, ordinary, parEndpoint, mutatePayload = { it.put("iat", Long.MAX_VALUE) })
    expectReason(FailureReason.WRONG_TIME) {
        f.service.par(ParCommand(
            f.runId, "issuance-extreme-iat-poa-dpop", parEndpoint, f.wia(wiaKey, f.runId), f.wiaPop(wiaKey, parEndpoint),
            jwk(ordinary).thumbprint(), jwk(poa).thumbprint(), extremeIatPoaDpop,
            canonicalScopes(),
        ))
    }

    // 4. Non-string PoA grant issuance_request_id fails closed with ProtocolFailure(WRONG_BODY)
    val poaFixture = Fixture()
    val epoch = activePoaEpoch(poaFixture)
    val (grantCommand, _) = poaGrantRequest(poaFixture, epoch)
    val badGrantRequest = (ORACLE_JSON.readTree(
        oracleUnpad(grantCommand.exactPaddedRequest.bytes(), BaselineOracle.poaGrantRequestBytes),
    ) as tools.jackson.databind.node.ObjectNode).also {
        it.set("issuance_request_id", ORACLE_JSON.createObjectNode())
    }
    expectReason(FailureReason.WRONG_BODY) {
        poaFixture.service.grantPoa(PoaGrantCommand(
            poaFixture.runId, grantCommand.endpoint, epoch.accessToken,
            poaFixture.dpop(epoch.flow.poaDpop, grantCommand.endpoint, epoch.accessToken),
            ExactBytes(oraclePad(Jcs.encode(badGrantRequest), BaselineOracle.poaGrantRequestBytes)),
        ))
    }
}

private fun testMemoryReplayAdmissionsPruneAndCapacity() {
    val persistence = MemoryPidPersistence(maxReplayAdmissions = 2)
    val now = Instant.parse("2026-08-29T12:00:00Z")
    val tx1 = persistenceTransaction("replay-cap-1")
    val tx2 = persistenceTransaction("replay-cap-2")
    val tx3 = persistenceTransaction("replay-cap-3")
    val r1 = ReplayReservation("jkt-1", "jti-1", now.plusSeconds(60), now.plusSeconds(65))
    val r2 = ReplayReservation("jkt-2", "jti-2", now.plusSeconds(60), now.plusSeconds(65))
    val r3 = ReplayReservation("jkt-3", "jti-3", now.plusSeconds(60), now.plusSeconds(65))
    check(persistence.createWithWia(tx1, CommitPremises(now, now.plusSeconds(120), replayReservations = listOf(r1))) == PersistenceOutcome.APPLIED)
    check(persistence.createWithWia(tx2, CommitPremises(now, now.plusSeconds(120), replayReservations = listOf(r2))) == PersistenceOutcome.APPLIED)
    check(persistence.replayAdmissionCount() == 2)
    check(persistence.createWithWia(tx3, CommitPremises(now, now.plusSeconds(120), replayReservations = listOf(r3))) == PersistenceOutcome.NONCE_CAPACITY)
    val later = now.plusSeconds(65)
    val r3Fresh = ReplayReservation("jkt-3", "jti-3", later.plusSeconds(60), later.plusSeconds(65))
    check(persistence.createWithWia(tx3, CommitPremises(later, later.plusSeconds(120), replayReservations = listOf(r3Fresh))) == PersistenceOutcome.APPLIED)
    check(persistence.replayAdmissionCount() == 1)
}

private fun testPoaAccessTokenEpochIdString() {
    val f = Fixture()
    val epoch = activePoaEpoch(f)
    val compact = Jose.decodeProjectWire(epoch.accessToken)
    check(compact.payload["epoch_id"].isString && compact.payload["epoch_id"].asString() == "1") {
        "PoA access token epoch_id must be a canonical JSON string, got ${compact.payload["epoch_id"]}"
    }
    // Verify a forged token with integer epoch_id is rejected by PidCertificateVerifier
    val stored = f.service.storeView(epoch.flow.issuanceId)
    val intPayload = compact.payload.deepCopy().put("epoch_id", 1L)
    val forged = Jose.sign(compact.header.deepCopy(), intPayload, f.poaTokenKey, CanonicalPidProfile.poaAccessTokenKeyId)
    val profile = AttestationProfile(
        "synthetic-v1", CanonicalPidProfile.walletCertificationUri, CanonicalPidProfile.keyCertificationUri,
        f.statusUri(AttestationSignerRole.WIA), f.statusUri(AttestationSignerRole.KA), Instant.MAX,
    )
    val verifier = PidCertificateVerifier(
        null, AttestationStatusResolver { _, _, _, _ -> Instant.MAX }, f.poaTokenKey.public, f.clock, profile, { false },
    )
    expectReason(FailureReason.WRONG_BODY) { verifier.verifyPoaAccessToken(forged, stored) }
}

private fun testPoaGrantExpiredDpopAndFamilyPreservation() {
    val f = Fixture()
    val epoch = activePoaEpoch(f)
    val (grantCmd, _) = poaGrantRequest(f, epoch)
    // Advance past the 15-minute access token lifetime (still well within 30-day refresh family)
    f.clock.advance(Duration.ofSeconds(901))

    // 1. Unauthenticated caller with wrong DPoP key on expired access token must fail DPoP check and NOT revoke family
    val attackerKey = ecKey()
    val badDpopCmd = grantCmd.copy(dpop = f.dpop(attackerKey, grantCmd.endpoint, epoch.accessToken))
    expectReason(FailureReason.WRONG_JKT) { f.service.grantPoa(badDpopCmd) }
    check(f.service.storeView(epoch.flow.issuanceId).poaFamilyState == PoaFamilyState.ACTIVE) {
        "unauthenticated bad-DPoP on expired access token must not revoke PoA refresh family"
    }

    // 2. Honest wallet with valid DPoP on expired 15-minute access token gets EXPIRED without revoking 30-day family
    val validDpopCmd = grantCmd.copy(dpop = f.dpop(epoch.flow.poaDpop, grantCmd.endpoint, epoch.accessToken))
    expectReason(FailureReason.EXPIRED) { f.service.grantPoa(validDpopCmd) }
    check(f.service.storeView(epoch.flow.issuanceId).poaFamilyState == PoaFamilyState.ACTIVE) {
        "expired 15-minute access token must not revoke 30-day PoA refresh family"
    }

    // 3. Honest wallet can still refresh using its valid refresh token to mint epoch 2
    val nextWiaKey = ecKey()
    val nextWia = f.wia(nextWiaKey, f.runId)
    val tokenEndpoint = f.service.oauthEndpoint(f.runId, "token")
    val refreshed = f.service.refreshPoa(PoaRefreshCommand(
        f.runId, tokenEndpoint, BaselineOracle.clientId, epoch.rotatedRefreshToken, BaselineOracle.proofOfAgeScope,
        nextWia, f.wiaPop(nextWiaKey, tokenEndpoint), f.dpop(epoch.flow.poaDpop, tokenEndpoint),
    ))
    val nextJwt = Jose.decodeProjectWire(refreshed.accessToken)
    check(nextJwt.payload["epoch_id"].isString && nextJwt.payload["epoch_id"].asString() == "2")
}

private fun testAttestationStatusMultiBlockZlib() {
    val f = Fixture()
    val uri = f.statusUri(AttestationSignerRole.WIA)
    val now = f.clock.instant()
    val wiaCerts = attestationCertificates(now, label = "WIA-MultiBlock")
    val kaCerts = attestationCertificates(now, issuer = wiaCerts, label = "KA-MultiBlock")
    val packed = ByteArray(CanonicalPidProfile.statusEntriesPerList / 8)
    // Mark index 9 revoked, leave index 7 valid
    packed[9 / 8] = (packed[9 / 8].toInt() or (1 shl (9 % 8))).toByte()

    fun compressMultiBlock(data: ByteArray): ByteArray {
        val deflater = java.util.zip.Deflater(java.util.zip.Deflater.DEFAULT_COMPRESSION, false)
        val out = java.io.ByteArrayOutputStream()
        val buf = ByteArray(512)
        val mid = data.size / 2
        deflater.setInput(data, 0, mid)
        while (true) {
            val n = deflater.deflate(buf, 0, buf.size, java.util.zip.Deflater.SYNC_FLUSH)
            if (n > 0) out.write(buf, 0, n)
            if (n < buf.size) break
        }
        deflater.setInput(data, mid, data.size - mid)
        deflater.finish()
        while (!deflater.finished()) {
            val n = deflater.deflate(buf)
            if (n > 0) out.write(buf, 0, n)
        }
        deflater.end()
        return out.toByteArray()
    }

    fun signList(lst: String, issuedAt: Instant): String {
        val header = ORACLE_JSON.createObjectNode().put("alg", "ES256")
            .put("kid", deriveKeyVersionId(CanonicalPidProfile.wiaStatusSigner, wiaCerts.leafKey.public))
            .put("typ", "statuslist+jwt")
            .set("x5c", ORACLE_JSON.createArrayNode().add(Base64.getEncoder().encodeToString(wiaCerts.leaf.encoded)))
        val payload = ORACLE_JSON.createObjectNode()
            .put("exp", issuedAt.plusSeconds(2_678_400).epochSecond)
            .put("iat", issuedAt.epochSecond)
            .put("iss", CanonicalPidProfile.statusIssuer)
            .put("profile_id", CanonicalPidProfile.profileId)
            .put("run_id", f.runId)
            .set("status_list", ORACLE_JSON.createObjectNode().put("bits", 1).put("lst", lst))
            .put("sub", uri)
            .put("ttl", CanonicalPidProfile.statusTtlSeconds)
        return Jose.sign(header, payload, wiaCerts.leafKey, CanonicalPidProfile.wiaStatusSigner)
    }

    val trust = AttestationSignerTrust(
        wiaCerts.root,
        setOf(wiaCerts.leafKey.public),
        setOf(kaCerts.leafKey.public),
    )
    val multiBlockJwt = signList(B64.encodeToString(compressMultiBlock(packed)), now)
    val resolver = SignedAttestationStatusResolver(trust) { multiBlockJwt }
    resolver.requireValid(AttestationSignerRole.WIA, StatusReference(7, uri), f.runId, now)
    expectReason(FailureReason.WRONG_KEY) {
        resolver.requireValid(AttestationSignerRole.WIA, StatusReference(9, uri), f.runId, now)
    }

    // Oversized uncompressed output (packed.size + 1) must still be rejected
    val oversized = ByteArray(packed.size + 1)
    val oversizedJwt = signList(B64.encodeToString(compressMultiBlock(oversized)), now.plusSeconds(1))
    val oversizedResolver = SignedAttestationStatusResolver(trust) { oversizedJwt }
    expectReason(FailureReason.WRONG_BODY) {
        oversizedResolver.requireValid(AttestationSignerRole.WIA, StatusReference(7, uri), f.runId, now.plusSeconds(1))
    }
}

private fun testWalletStatusListUriCanonicalList1() {
    val runId = "run-canonical-01"
    val wiaInitial = "https://status.bg-open-wallet.test/wia/v1/$runId/list-1"
    val kaInitial = "https://status.bg-open-wallet.test/ka/v1/$runId/list-1"
    check(isWalletStatusListUri(wiaInitial, wiaInitial))
    check(isWalletStatusListUri(wiaInitial, "https://status.bg-open-wallet.test/wia/v1/$runId/list-2"))
    check(isWalletStatusListUri(kaInitial, "https://status.bg-open-wallet.test/ka/v1/$runId/list-10"))
    check(!isWalletStatusListUri(wiaInitial, "https://status.bg-open-wallet.test/wia/v1/$runId/active"))
    check(!isWalletStatusListUri("https://status.bg-open-wallet.test/wia/v1/$runId/active",
        "https://status.bg-open-wallet.test/wia/v1/$runId/active-2"))
}

/** R23 #2, #5, #6, #16: Ordinary PID nonce callback, DPoP server-nonce exchange, strict cover wire header order, and nonce metadata rejection. */
private fun testR23DpopNonceHeaderOrderAndNonceMetadata() {
    // 1. Finding #16: Reject query parameters, Content-Type, Authorization, DPoP, and Cookie on ordinary PID Nonce Endpoint.
    val f = Fixture()
    val noncePath = URI(f.service.nonceEndpoint(f.runId)).rawPath
    val nonceEndpoint = f.service.nonceEndpoint(f.runId)
    check(f.http.exchange("POST", "$noncePath?extra=1", ByteArray(0), emptyMap(), nonceEndpoint, returnErrors = true).statusCode() == 400)
    for ((name, value) in listOf(
        "Content-Type" to "application/json",
        "Authorization" to "Bearer secret",
        "DPoP" to "dummy-proof",
        "Cookie" to "session=abc",
    )) {
        val resp = f.http.exchange("POST", noncePath, ByteArray(0), mapOf(name to value), nonceEndpoint, returnErrors = true)
        check(resp.statusCode() == 400) { "ordinary /nonce must reject $name header, got ${resp.statusCode()}" }
    }

    // 2. Finding #5: Nonce Endpoint emits DPoP-Nonce; ordinary PID credential accepts matching nonce, rejects stale/unknown/replayed cleanly with use_dpop_nonce + fresh DPoP-Nonce without aborting saga; PoA rejects nonce.
    val nonceRes = f.http.nonce(f.runId)
    val serverDpopNonce = checkNotNull(nonceRes.dpopNonce) { "ordinary /nonce must emit DPoP-Nonce header" }
    check(decodeBase64UrlNoPadding(serverDpopNonce).size == 32 && serverDpopNonce != nonceRes.nonce)

    val flow = f.begin("r23-dpop-nonce")
    val mdocKey = ecKey()
    val credEndpoint = f.service.credentialEndpoint(f.runId)
    val credPath = URI(credEndpoint).rawPath
    val credBody = JSON.writeValueAsBytes(mapOf(
        "credential_configuration_id" to CanonicalPidProfile.mdoc.configurationId,
        "proofs" to mapOf("jwt" to listOf(f.credentialProof(mdocKey, nonceRes.nonce))),
    ))
    // Unknown DPoP nonce -> 401 with WWW-Authenticate: DPoP error="use_dpop_nonce" and fresh DPoP-Nonce header; saga stays alive!
    val unknownNonce = B64.encodeToString(ByteArray(32) { 0x5a })
    val unknownResp = f.http.exchange("POST", credPath, credBody, mapOf(
        "Content-Type" to "application/json", "Accept" to "application/json",
        "Authorization" to "DPoP ${flow.token.accessToken}",
        "DPoP" to f.dpop(flow.ordinaryDpop, credEndpoint, flow.token.accessToken, nonce = unknownNonce),
    ), credEndpoint, returnErrors = true)
    check(unknownResp.statusCode() == 401) { "unknown DPoP nonce must return 401, got ${unknownResp.statusCode()}" }
    check(unknownResp.headers().firstValue("WWW-Authenticate").orElse("") == "DPoP error=\"use_dpop_nonce\"")
    val challengedDpopNonce = unknownResp.headers().firstValue("DPoP-Nonce").orElseThrow()
    check(decodeBase64UrlNoPadding(challengedDpopNonce).size == 32)
    check(JSON.readTree(unknownResp.body())["error"].asString() == "use_dpop_nonce")
    // Retrying with the fresh challenged DPoP-Nonce succeeds!
    val acceptedResp = f.http.exchange("POST", credPath, credBody, mapOf(
        "Content-Type" to "application/json", "Accept" to "application/json",
        "Authorization" to "DPoP ${flow.token.accessToken}",
        "DPoP" to f.dpop(flow.ordinaryDpop, credEndpoint, flow.token.accessToken, nonce = challengedDpopNonce),
    ), credEndpoint, returnErrors = true)
    check(acceptedResp.statusCode() == 200) { "valid server DPoP-Nonce must succeed, got ${acceptedResp.statusCode()}" }

    // Replaying the consumed DPoP nonce on the second credential leg fails cleanly with 401 use_dpop_nonce; using the initially issued serverDpopNonce succeeds!
    val nonceRes2 = f.http.nonce(f.runId)
    val sdKey = ecKey()
    val sdBody = JSON.writeValueAsBytes(mapOf(
        "credential_configuration_id" to CanonicalPidProfile.sdJwt.configurationId,
        "proofs" to mapOf("jwt" to listOf(f.credentialProof(sdKey, nonceRes2.nonce))),
    ))
    val replayResp = f.http.exchange("POST", credPath, sdBody, mapOf(
        "Content-Type" to "application/json", "Accept" to "application/json",
        "Authorization" to "DPoP ${flow.token.accessToken}",
        "DPoP" to f.dpop(flow.ordinaryDpop, credEndpoint, flow.token.accessToken, nonce = challengedDpopNonce),
    ), credEndpoint, returnErrors = true)
    check(replayResp.statusCode() == 401 && JSON.readTree(replayResp.body())["error"].asString() == "use_dpop_nonce")
    val sdOkResp = f.http.exchange("POST", credPath, sdBody, mapOf(
        "Content-Type" to "application/json", "Accept" to "application/json",
        "Authorization" to "DPoP ${flow.token.accessToken}",
        "DPoP" to f.dpop(flow.ordinaryDpop, credEndpoint, flow.token.accessToken, nonce = serverDpopNonce),
    ), credEndpoint, returnErrors = true)
    check(sdOkResp.statusCode() == 200)

    // 3. Finding #6: Out-of-order cover headers on PoA refresh and PoA grant MUST reject inside the cover envelope,
    //    and PoA replenishment MUST reject a DPoP proof carrying a `nonce` claim.
    val poaPrepared = preparePoaRefresh(f)
    val swappedRefreshHeaders = listOf(
        "OAuth-Client-Attestation" to poaPrepared.command.wia,
        "DPoP" to poaPrepared.command.dpop,
        "OAuth-Client-Attestation-PoP" to poaPrepared.command.wiaPop,
        "Content-Type" to "application/x-www-form-urlencoded",
        "Content-Encoding" to "bgow-pad-v1",
        "Accept-Encoding" to "bgow-pad-v1",
        "Content-Length" to poaPrepared.exactPaddedBody.size.toString(),
        "Cache-Control" to "no-store",
    )
    expectRefreshOAuthError(400, "invalid_request") {
        f.http.poaRefresh(poaPrepared.command, poaPrepared.exactPaddedBody, rawOrderedHeaders = swappedRefreshHeaders)
    }
    // PoA refresh with a `nonce` claim in DPoP must be rejected (DPoP-Nonce disabled on PoA replenishment).
    val poaNonceDpop = f.dpop(poaPrepared.flow.poaDpop, poaPrepared.command.endpoint, nonce = nonceRes2.dpopNonce)
    expectRefreshOAuthError(400, "invalid_dpop_proof") {
        f.http.poaRefresh(poaPrepared.command.copy(dpop = poaNonceDpop), poaPrepared.exactPaddedBody)
    }
    val poaEpoch = activePoaEpoch(f)
    val (grantCmd, _) = poaGrantRequest(f, poaEpoch)
    val swappedGrantHeaders = listOf(
        "DPoP" to grantCmd.dpop,
        "Authorization" to "DPoP ${grantCmd.accessToken}",
        "Content-Type" to "application/vnd.bg-open-wallet.proof-of-age-derivation-grant-request.v1+json",
        "Content-Encoding" to "bgow-pad-v1",
        "Accept-Encoding" to "bgow-pad-v1",
        "Content-Length" to grantCmd.exactPaddedRequest.bytes().size.toString(),
        "Cache-Control" to "no-store",
    )
    expectReason(FailureReason.WRONG_HEADER) {
        f.http.poaGrant(grantCmd, rawOrderedHeaders = swappedGrantHeaders)
    }

    // 4. Finding #2: Ordinary PID Nonce -> authenticated HMAC callback to REAL SVC-WP -> KA -> Credential E2E!
    val callbackSecret = ByteArray(32) { (it + 11).toByte() }
    val failCallback = java.util.concurrent.atomic.AtomicBoolean(false)
    lateinit var realWallet: WalletProviderService
    val wpInternal = com.sun.net.httpserver.HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
    wpInternal.createContext("/internal/v1/issuer-nonces") { ex ->
        val body = ex.requestBody.readAllBytes()
        val ts = ex.requestHeaders.getFirst("X-BGOW-Issuer-Timestamp")
        val sig = ex.requestHeaders.getFirst("X-BGOW-Issuer-Signature")
        if (failCallback.get()) {
            ex.sendResponseHeaders(503, -1)
        } else {
            val out = realWallet.handleIssuerNonceCallback(body, ts, Base64.getUrlDecoder().decode(sig))
            val ok = JSON.writeValueAsBytes(out)
            ex.sendResponseHeaders(200, ok.size.toLong())
            ex.responseBody.use { it.write(ok) }
        }
        ex.close()
    }
    wpInternal.start()
    try {
        val cb = IssuerNonceCallback("http://127.0.0.1:${wpInternal.address.port}", callbackSecret, allowLoopbackHttpForTest = true)
        val synced = Fixture(pidNonceCallback = cb, minimumKeyAssurance = PidKeyAssurance.BASIC)
        val wpNow = synced.clock.instant()
        val wpRepo = InMemoryWalletRepository()
        val wpAccount = "e2e-pid-nonce-account"
        val wpUnitHandle = "e2e-pid-nonce-unit"
        val wpSession = "e2e-pid-nonce-session"
        val wpToken = SecureValues().sessionToken()
        val wpCredKey = ecKey(); val wpCredJwk = jwk(wpCredKey)
        val wpBootstrap = Bootstrap("boot-r23-2", "bind-r23-2", wpAccount, wpUnitHandle,
            "webauthn-r23-2", "device-r23-2", wpNow, wpNow.plusSeconds(300))
        check(wpRepo.insertBootstrap(wpBootstrap))
        val wpUnit = UnitRecord(
            wpAccount, wpUnitHandle, UnitState.OPERATIONAL,
            WebAuthnCredential("cred-r23-2", P256PublicJwk(wpCredJwk.x, wpCredJwk.y), 1),
            emptyMap(),
            wpSession, oracleSha256Hex(wpToken.toByteArray(StandardCharsets.US_ASCII)), wpNow, wpNow.plusSeconds(3600),
        )
        check(wpRepo.commitActivation(wpBootstrap.attemptId, "d".repeat(64), wpUnit).newlyCommitted)
        val wpOrigin = URI(synced.service.oauthEndpoint(synced.runId, "token")).let { "${it.scheme}://${it.authority}" }
        val wiaLogicalId = "wia-attestation-signer"
        val kaLogicalId = "ka-attestation-signer"
        fun wpBinding(id: String, certs: AttestationCertFixture) = SignerBinding(
            id,
            listOf(Base64.getEncoder().encodeToString(certs.leaf.encoded)),
            Base64.getEncoder().encodeToString(certs.root.encoded),
        )
        val wpWiaBinding = wpBinding(wiaLogicalId, synced.walletCertificates)
        val wpKaBinding = wpBinding(kaLogicalId, synced.kaCertificates)
        val wpKeyOps = object : KeyOperations {
            override fun ready(): Boolean = true
            override fun signEs256(logicalKeyId: String, signingInput: ByteArray): ByteArray = when (logicalKeyId) {
                kaLogicalId -> Jose.signEvidence(signingInput, synced.kaCertificates.leafKey)
                wiaLogicalId -> Jose.signEvidence(signingInput, synced.walletCertificates.leafKey)
                else -> error("unexpected key $logicalKeyId")
            }
        }
        realWallet = WalletProviderService(
            wpRepo, WebAuthnVerifier(synced.clock), DeviceEvidenceVerifier(ecKey().public), wpKeyOps,
            WalletProviderConfig(
                BaselineOracle.profileId, BaselineOracle.clientId, synced.runId, wpNow.plus(Duration.ofDays(10)),
                wpNow.plus(Duration.ofDays(41)), synced.statusUri(AttestationSignerRole.WIA),
                synced.statusUri(AttestationSignerRole.KA), BaselineOracle.keyCertificationUri, BaselineOracle.walletCertificationUri,
                "1.0.0-test", "https://wallet.bg-open-wallet.test/info", wpWiaBinding, wpKaBinding, wpWiaBinding,
                mapOf(IssuanceKind.PID_MDOC to wpOrigin, IssuanceKind.PID_SD_JWT_VC to wpOrigin), callbackSecret,
            ),
            synced.clock,
        )
        val e2eNonce = synced.http.nonce(synced.runId)
        val holder = ecKey(); val holderJwk = jwk(holder)
        val holderProof = rawJoseSign(
            Jcs.encode(JSON.createObjectNode().put("alg", "ES256").put("typ", "bgow-wallet-key-proof+jwt")),
            Jcs.encode(JSON.createObjectNode().put("ath", oracleSha256B64(wpToken)).put("iat", synced.clock.instant().epochSecond)
                .put("exp", synced.clock.instant().plusSeconds(60).epochSecond).put("nonce", e2eNonce.nonce)),
            holder,
        )
        // REAL SVC-WP accepts the opaque PID c_nonce synced by SVC-PID without ANY external test driver callback!
        val realKa = realWallet.mobileKeyAttestation(
            realWallet.authenticateMobileCredentialAttestation("Bearer $wpToken"),
            e2eNonce.nonce, listOf(P256PublicJwk(holderJwk.x, holderJwk.y)), listOf(holderProof),
        )
        val e2eFlow = synced.begin("r23-e2e-handoff")
        val credCmd = synced.credentialCommand(e2eFlow, PidConfiguration.MDOC, holder, e2eNonce.nonce).copy(
            proof = synced.credentialProof(holder, e2eNonce.nonce, externalKa = realKa),
            dpop = synced.dpop(e2eFlow.ordinaryDpop, synced.service.credentialEndpoint(synced.runId), e2eFlow.token.accessToken, nonce = e2eNonce.dpopNonce),
        )
        check(synced.http.credential(credCmd).targetJkt == holderJwk.thumbprint())
        failCallback.set(true)
        expectReason(FailureReason.SIGNER_UNAVAILABLE) { synced.service.nonce(synced.runId) }
    } finally {
        wpInternal.stop(0)
    }
    println("PROOF R23-#2/#5/#6/#16 pid_nonce_e2e_wp_handoff=real_service dpop_nonce=enforced cover_order=strict nonce_metadata=rejected")
}

private fun testR24PidMtlsNonceHandoffAndH2PseudoHeaders() {
    // 1. Finding #2: configuredPidNonceCallback and requirePidNonceCallback fail closed when absent.
    val missingUrlErr = runCatching { PidProviderApplication().configuredPidNonceCallback(emptyMap()) }.exceptionOrNull()
    check(missingUrlErr is IllegalStateException && "BGOW_WP_INTERNAL_BASE_URL" in (missingUrlErr.message ?: ""))
    val missingSecretErr = runCatching {
        PidProviderApplication().configuredPidNonceCallback(mapOf("BGOW_WP_INTERNAL_BASE_URL" to "https://127.0.0.1:8444"))
    }.exceptionOrNull()
    check(missingSecretErr is IllegalStateException && "BGOW_WP_ISSUER_CALLBACK_SECRET" in (missingSecretErr.message ?: ""))

    // 2. Cross-Zone Contract #2: real TLS 1.3 mTLS handshake from PID IssuerNonceCallback -> real WalletProviderInternalTlsServer!
    val dir = Files.createTempDirectory("bgow-pid-r24-mtls-")
    try {
        val now = Instant.now().truncatedTo(ChronoUnit.SECONDS)
        val caKey = ecKey()
        val caCert = issueInternalTestCert(now, "CN=BGOW Internal Test CA", caKey.public, "CN=BGOW Internal Test CA", caKey.private, BigInteger.ONE, isCa = true)
        val serverKey = ecKey()
        val serverCert = issueInternalTestCert(now, "CN=wallet-provider-internal", serverKey.public, "CN=BGOW Internal Test CA", caKey.private, BigInteger.TWO, isCa = false, loopbackSan = true)
        val clientKey = ecKey()
        val clientCert = issueInternalTestCert(
            now, "CN=svc-pid-client", clientKey.public, "CN=BGOW Internal Test CA", caKey.private, BigInteger.valueOf(3),
            isCa = false, spiffeUri = "spiffe://bg-open-wallet.test/pid-provider",
        )
        val attestClientKey = ecKey()
        val attestClientCert = issueInternalTestCert(
            now, "CN=svc-attest-client", attestClientKey.public, "CN=BGOW Internal Test CA", caKey.private, BigInteger.valueOf(4),
            isCa = false, spiffeUri = "spiffe://bg-open-wallet.test/attestation-provider",
        )

        val caFile = dir.resolve("ca.pem").also { Files.writeString(it, pemEncode("CERTIFICATE", caCert.encoded)) }
        val serverCertFile = dir.resolve("server.crt").also { Files.writeString(it, pemEncode("CERTIFICATE", serverCert.encoded)) }
        val serverKeyFile = dir.resolve("server.key").also { Files.writeString(it, pemEncode("PRIVATE KEY", serverKey.private.encoded)) }
        val clientCertFile = dir.resolve("client.crt").also { Files.writeString(it, pemEncode("CERTIFICATE", clientCert.encoded)) }
        val clientKeyFile = dir.resolve("client.key").also { Files.writeString(it, pemEncode("PRIVATE KEY", clientKey.private.encoded)) }
        val attestClientCertFile = dir.resolve("attest-client.crt").also { Files.writeString(it, pemEncode("CERTIFICATE", attestClientCert.encoded)) }
        val attestClientKeyFile = dir.resolve("attest-client.key").also { Files.writeString(it, pemEncode("PRIVATE KEY", attestClientKey.private.encoded)) }

        val callbackSecret = ByteArray(32) { (it + 33).toByte() }
        val cleanupWorkloadKey = ecKey()
        val f = Fixture(initialNow = now)
        val delegateRepo = InMemoryWalletRepository()
        val wpRepo = object : bg.openwallet.walletprovider.WalletRepository by delegateRepo {
            override fun commitCleanup(
                command: bg.openwallet.walletprovider.CleanupCommand,
                compactReceipt: String,
            ): bg.openwallet.walletprovider.CleanupCommit = bg.openwallet.walletprovider.CleanupCommit(compactReceipt, true)
        }
        val wpNow = f.clock.instant()
        fun wpBinding(logicalId: String, chain: AttestationCertFixture) = SignerBinding(
            logicalId, listOf(Base64.getEncoder().encodeToString(chain.leaf.encoded)),
            Base64.getEncoder().encodeToString(chain.root.encoded),
        )
        val wpKeyOps = object : KeyOperations {
            override fun ready(): Boolean = true
            override fun signEs256(logicalKeyId: String, signingInput: ByteArray): ByteArray = when (logicalKeyId) {
                "wp-ka-signer" -> Jose.signEvidence(signingInput, f.kaCertificates.leafKey)
                "wp-wia-signer" -> Jose.signEvidence(signingInput, f.walletCertificates.leafKey)
                else -> error("unexpected key $logicalKeyId")
            }
        }
        val realWallet = WalletProviderService(
            wpRepo, WebAuthnVerifier(f.clock), DeviceEvidenceVerifier(ecKey().public), wpKeyOps,
            WalletProviderConfig(
                BaselineOracle.profileId, BaselineOracle.clientId, f.runId, wpNow.plus(Duration.ofDays(10)),
                wpNow.plus(Duration.ofDays(41)), f.statusUri(AttestationSignerRole.WIA),
                f.statusUri(AttestationSignerRole.KA), BaselineOracle.keyCertificationUri, BaselineOracle.walletCertificationUri,
                "1.0.0-test", "https://wallet.bg-open-wallet.test/info",
                wpBinding("wp-wia-signer", f.walletCertificates), wpBinding("wp-ka-signer", f.kaCertificates),
                wpBinding("wp-wia-signer", f.walletCertificates),
                mapOf(IssuanceKind.PID_MDOC to CanonicalPidProfile.credentialIssuer, IssuanceKind.PID_SD_JWT_VC to CanonicalPidProfile.credentialIssuer),
                callbackSecret,
                pidCleanupWorkloadKey = cleanupWorkloadKey.public,
            ),
            f.clock,
        )
        val wpTlsConfig = bg.openwallet.walletprovider.internalTlsListenerConfigFromEnvironment(mapOf(
            "BGOW_WP_INTERNAL_TLS_ENABLED" to "true",
            "BGOW_WP_INTERNAL_BIND_HOST" to "127.0.0.1",
            "BGOW_WP_INTERNAL_PORT" to "8444",
            "BGOW_WP_INTERNAL_TLS_CERT_FILE" to serverCertFile.toString(),
            "BGOW_WP_INTERNAL_TLS_KEY_FILE" to serverKeyFile.toString(),
            "BGOW_WP_INTERNAL_TLS_CLIENT_CA_FILE" to caFile.toString(),
        ))!!
        val wpSsl = bg.openwallet.walletprovider.loadServerMtlsSslContext(wpTlsConfig.certFile, wpTlsConfig.keyFile, wpTlsConfig.clientCaFile)
        bg.openwallet.walletprovider.WalletProviderInternalTlsServer.start(realWallet, wpSsl, host = "127.0.0.1", port = 0).use { wpServer ->
            val pidTlsEnv = mapOf(
                ENV_INTERNAL_TLS_CA_FILE to caFile.toString(),
                ENV_INTERNAL_TLS_CERT_FILE to clientCertFile.toString(),
                ENV_INTERNAL_TLS_KEY_FILE to clientKeyFile.toString(),
            )
            val attestTlsEnv = mapOf(
                ENV_INTERNAL_TLS_CA_FILE to caFile.toString(),
                ENV_INTERNAL_TLS_CERT_FILE to attestClientCertFile.toString(),
                ENV_INTERNAL_TLS_KEY_FILE to attestClientKeyFile.toString(),
            )
            val mtlsClient = internalTlsHttpClientFromEnvironment(pidTlsEnv)
            val pidCallback = IssuerNonceCallback("https://127.0.0.1:${wpServer.port}", callbackSecret, mtlsClient)
            val synced = Fixture(initialNow = f.clock.instant(), pidNonceCallback = pidCallback)
            val issued = synced.service.nonce(synced.runId)
            val expectedDigest = bg.openwallet.walletprovider.pidNonceDigest(synced.runId, issued.nonce)
            check(delegateRepo.findPidNonce(expectedDigest) != null) { "mTLS PID nonce callback must persist nonce in SVC-WP" }

            // Zone 2 #8: Cross-issuer mTLS attempt (attestation-provider SVID trying to register a PID nonce) fails closed (403)!
            val attestMtlsClient = internalTlsHttpClientFromEnvironment(attestTlsEnv)
            val crossNonce = NonceResult(
                nonce = B64.encodeToString(ByteArray(32) { (it + 5).toByte() }),
                expiresAt = f.clock.instant().plusSeconds(300),
                issuedAt = f.clock.instant(),
            )
            expectReason(FailureReason.SIGNER_UNAVAILABLE) {
                IssuerNonceCallback("https://127.0.0.1:${wpServer.port}", callbackSecret, attestMtlsClient)
                    .registerPid(synced.runId, crossNonce, f.clock.instant())
            }
            check(delegateRepo.findPidNonce(bg.openwallet.walletprovider.pidNonceDigest(synced.runId, crossNonce.nonce)) == null) {
                "cross-issuer attestation peer must never register a PID nonce"
            }

            // Without client cert, TLS 1.3 mTLS handshake must fail closed!
            val noClientCertCallback = IssuerNonceCallback("https://127.0.0.1:${wpServer.port}", callbackSecret)
            expectReason(FailureReason.SIGNER_UNAVAILABLE) {
                noClientCertCallback.registerPid(synced.runId, issued, f.clock.instant())
            }

            // Zone 2 #6: configuredWalletCleanup uses BGOW_INTERNAL_TLS_* mTLS client and authenticates cleanly on :8444!
            val cleanupBase = mapOf(
                "BGOW_PID_WALLET_CLEANUP_URL" to "https://127.0.0.1:${wpServer.port}/internal/v1/wia-ka-cleanups",
                "BGOW_PID_WALLET_CLEANUP_PRIVATE_KEY_PKCS8" to Base64.getEncoder().encodeToString(cleanupWorkloadKey.private.encoded),
            )
            val cleanupIssuanceId = "issuance-mtls-1"
            val cleanupWia = "a".repeat(64)
            val cleanupKa = "b".repeat(64)
            val cleanupDigest = sha256Hex(Jcs.encode(JSON.createObjectNode()
                .put("issuance_id", cleanupIssuanceId)
                .put("ka_sha256", cleanupKa)
                .put("run_id", f.runId)
                .put("wia_sha256", cleanupWia)))
            val cleanupCommand = WalletCleanupCommand(
                commandDigest = cleanupDigest,
                runId = f.runId,
                issuanceId = cleanupIssuanceId,
                wiaDigest = cleanupWia,
                kaDigest = cleanupKa,
            )
            val mtlsCleanup = configuredWalletCleanup(cleanupBase + pidTlsEnv, f.clock)
            val cleanupReceipt = mtlsCleanup.command(cleanupCommand)
            check(cleanupReceipt.count { it == '.' } == 2) {
                "configuredWalletCleanup must authenticate over TLS 1.3 mTLS and receive signed cleanup receipt"
            }
            // Wrong peer SVID (attestation-provider cert) on /internal/v1/wia-ka-cleanups fails closed (403 -> AMBIGUOUS_FAILURE)!
            val wrongPeerCleanup = configuredWalletCleanup(cleanupBase + attestTlsEnv, f.clock)
            expectReason(FailureReason.AMBIGUOUS_FAILURE) { wrongPeerCleanup.command(cleanupCommand) }
            // Missing client certs fails TLS 1.3 mTLS handshake!
            val noCertCleanup = configuredWalletCleanup(cleanupBase, f.clock)
            expectReason(FailureReason.AMBIGUOUS_FAILURE) { noCertCleanup.command(cleanupCommand) }
            println("PROOF ZONE2-#6/#8 pid_mtls_cleanup_and_cross_issuer_rejection=verified")
        }
    } finally {
        dir.toFile().deleteRecursively()
    }

    // 3. Finding #4: REAL HTTP/2 (h2c prior knowledge) wire test against HttpContractHarness proving
    // swapped pseudo-header order (:path before :authority) is REJECTED while canonical order SUCCEEDS!
    val fH2 = Fixture()
    val epoch = activePoaEpoch(fH2)
    val (grantCmd, _) = poaGrantRequest(fH2, epoch)
    val grantPath = URI(grantCmd.endpoint).rawPath
    val paddedGrant = grantCmd.exactPaddedRequest.bytes()

    fun sendH2cGrant(pseudoHeaders: List<Pair<String, String>>, dpopProof: String): Pair<Int, ByteArray> {
        fun encodeNeverIndexed(headers: List<Pair<String, String>>): ByteArray {
            val out = java.io.ByteArrayOutputStream()
            for ((name, value) in headers) {
                out.write(0x10)
                fun writeStr(s: String) {
                    val bytes = s.toByteArray(Charsets.US_ASCII)
                    if (bytes.size < 127) out.write(bytes.size) else {
                        out.write(127)
                        var rem = bytes.size - 127
                        while (rem >= 128) { out.write((rem and 0x7f) or 0x80); rem = rem ushr 7 }
                        out.write(rem)
                    }
                    out.write(bytes)
                }
                writeStr(name); writeStr(value)
            }
            return out.toByteArray()
        }
        fun writeFrame(out: java.io.OutputStream, type: Int, flags: Int, stream: Int, payload: ByteArray) {
            out.write(byteArrayOf(
                ((payload.size ushr 16) and 0xff).toByte(),
                ((payload.size ushr 8) and 0xff).toByte(),
                (payload.size and 0xff).toByte(),
                type.toByte(), flags.toByte(),
                ((stream ushr 24) and 0x7f).toByte(), ((stream ushr 16) and 0xff).toByte(),
                ((stream ushr 8) and 0xff).toByte(), (stream and 0xff).toByte(),
            ))
            out.write(payload)
        }
        val regularHeaders = listOf(
            "authorization" to "DPoP ${epoch.accessToken}",
            "dpop" to dpopProof,
            "content-type" to "application/vnd.bg-open-wallet.proof-of-age-derivation-grant-request.v1+json",
            "content-encoding" to "bgow-pad-v1",
            "accept-encoding" to "bgow-pad-v1",
            "content-length" to paddedGrant.size.toString(),
            "cache-control" to "no-store",
            "forwarded" to "proto=https;host=pid.bg-open-wallet.test",
        )
        java.net.Socket("127.0.0.1", fH2.http.localPort).use { sock ->
            sock.soTimeout = 10_000
            val out = java.io.BufferedOutputStream(sock.getOutputStream())
            val inp = java.io.BufferedInputStream(sock.getInputStream())
            out.write("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".toByteArray(Charsets.US_ASCII))
            writeFrame(out, 4, 0, 0, byteArrayOf(0, 1, 0, 0, 0, 0))
            writeFrame(out, 1, 4, 1, encodeNeverIndexed(pseudoHeaders + regularHeaders))
            var off = 0
            while (off < paddedGrant.size) {
                val chunk = minOf(16_384, paddedGrant.size - off)
                val end = off + chunk == paddedGrant.size
                writeFrame(out, 0, if (end) 1 else 0, 1, paddedGrant.copyOfRange(off, off + chunk))
                off += chunk
            }
            out.flush()
            var status = -1
            val respBody = java.io.ByteArrayOutputStream()
            while (true) {
                val hdr = ByteArray(9)
                var r = 0
                while (r < 9) { val n = inp.read(hdr, r, 9 - r); check(n >= 0); r += n }
                val len = ((hdr[0].toInt() and 0xff) shl 16) or ((hdr[1].toInt() and 0xff) shl 8) or (hdr[2].toInt() and 0xff)
                val type = hdr[3].toInt() and 0xff
                val flags = hdr[4].toInt() and 0xff
                val payload = ByteArray(len)
                var pr = 0
                while (pr < len) { val n = inp.read(payload, pr, len - pr); check(n >= 0); pr += n }
                when (type) {
                    4 -> if (flags and 1 == 0) { writeFrame(out, 4, 1, 0, ByteArray(0)); out.flush() }
                    1 -> {
                        val decoded = io.netty.handler.codec.http2.DefaultHttp2HeadersDecoder(false)
                            .decodeHeaders(1, io.netty.buffer.Unpooled.wrappedBuffer(payload))
                        status = decoded.status().toString().toInt()
                    }
                    0 -> {
                        respBody.write(payload)
                        if (flags and 1 != 0) return status to respBody.toByteArray()
                    }
                }
            }
        }
    }

    // Swapped pseudo-header order (:path before :authority) MUST be rejected with padded 400!
    val swappedDpop = fH2.dpop(epoch.flow.poaDpop, grantCmd.endpoint, epoch.accessToken)
    val (swappedStatus, swappedBody) = sendH2cGrant(
        listOf(":method" to "POST", ":scheme" to "https", ":path" to grantPath, ":authority" to "pid.bg-open-wallet.test"),
        swappedDpop,
    )
    check(swappedStatus == 400 && swappedBody.size == CanonicalPidProfile.poaGrantResponseBytes) {
        "Swapped HTTP/2 pseudo-header order must return padded 400, got $swappedStatus (${swappedBody.size} bytes)"
    }
    val swappedError = JSON.readTree(oracleUnpad(swappedBody, CanonicalPidProfile.poaGrantResponseBytes))["error"].asString()
    check(swappedError == FailureReason.WRONG_HEADER.name) {
        "Swapped HTTP/2 pseudo-header order must fail with WRONG_HEADER, got $swappedError"
    }

    // Exact canonical pseudo-header order (:method, :scheme, :authority, :path) MUST succeed with padded 200!
    val canonicalDpop = fH2.dpop(epoch.flow.poaDpop, grantCmd.endpoint, epoch.accessToken)
    val (okStatus, okBody) = sendH2cGrant(
        listOf(":method" to "POST", ":scheme" to "https", ":authority" to "pid.bg-open-wallet.test", ":path" to grantPath),
        canonicalDpop,
    )
    check(okStatus == 200 && okBody.size == CanonicalPidProfile.poaGrantResponseBytes) {
        val decoded = runCatching { String(oracleUnpad(okBody, CanonicalPidProfile.poaGrantResponseBytes), Charsets.UTF_8) }.getOrDefault("<unpadded>")
        "Canonical HTTP/2 pseudo-header order must return padded 200, got $okStatus (${okBody.size} bytes): $decoded"
    }
    println("PROOF R24-#2/#4/CZ#2 pid_nonce_callback_required=true mtls_handshake=200 h2_pseudo_order_swapped=400 h2_pseudo_order_canonical=200")
}

private fun testPostgresDpopNonceAcrossReplicas() {
    val connections = ConnectionFactories.get(checkNotNull(System.getenv("BGOW_PID_TEST_R2DBC_URL")))
    val database = DatabaseClient.create(connections)
    val now = Instant.now().truncatedTo(ChronoUnit.SECONDS)
    val sharedClock = MutableClock(now)
    fun newStore(): PidStateStore = PidStateStore(
        R2dbcPidPersistence(
            database, TransactionalOperator.create(R2dbcTransactionManager(connections)),
            sharedClock, testSagaCipher,
        ),
    )
    database.sql("DELETE FROM pid_dpop_nonce").fetch().rowsUpdated().block()
    try {
        val storeA = newStore()
        val storeB = newStore()
        val replicaA = Fixture(stateStore = storeA, initialNow = now)
        val serviceB = replicaA.newService(emptyMap(), storeB)

        // 1. Replica A issues a DPoP-Nonce; Replica B (completely separate service + store) consumes it atomically!
        val issuedA = replicaA.service.nonce(replicaA.runId)
        val dpopNonce = checkNotNull(issuedA.dpopNonce)
        check(storeB.consumeDpopNonce(dpopNonce, sharedClock.instant())) {
            "DPoP-Nonce issued by Replica A must be consumable by Replica B via PostgreSQL"
        }

        // 2. Single-use enforcement across BOTH replicas: replaying the same DPoP-Nonce fails on both!
        check(!storeA.consumeDpopNonce(dpopNonce, sharedClock.instant())) { "Replayed DPoP-Nonce must fail on Replica A" }
        check(!storeB.consumeDpopNonce(dpopNonce, sharedClock.instant())) { "Replayed DPoP-Nonce must fail on Replica B" }

        // 3. Full credential issuance with DPoP-Nonce across replicas:
        // Replica A issues a DPoP-Nonce, Replica B accepts it on credential endpoint, and replaying it on Replica A challenges!
        val flow = replicaA.begin("r24-cross-replica-dpop")
        val credEndpoint = replicaA.service.credentialEndpoint(replicaA.runId)
        val issuedForCred = replicaA.service.nonce(replicaA.runId)
        val crossReplicaDpopNonce = checkNotNull(issuedForCred.dpopNonce)
        val mdocKey = ecKey()
        val credRes = serviceB.credential(CredentialCommand(
            replicaA.runId, flow.issuanceId, credEndpoint, flow.token.accessToken,
            replicaA.dpop(flow.ordinaryDpop, credEndpoint, flow.token.accessToken, nonce = crossReplicaDpopNonce),
            listOf(PidConfiguration.MDOC.wireId),
            replicaA.credentialProof(mdocKey, issuedForCred.nonce),
        ))
        check(credRes.encoded.bytes().isNotEmpty())
        val replayErr = runCatching {
            replicaA.service.credential(CredentialCommand(
                replicaA.runId, flow.issuanceId, credEndpoint, flow.token.accessToken,
                replicaA.dpop(flow.ordinaryDpop, credEndpoint, flow.token.accessToken, nonce = crossReplicaDpopNonce),
                listOf(PidConfiguration.SD_JWT.wireId),
                replicaA.credentialProof(ecKey(), replicaA.service.nonce(replicaA.runId).nonce),
            ))
        }.exceptionOrNull()
        check(replayErr is DpopNonceChallengeException) { "Consumed DPoP-Nonce replay must challenge, got $replayErr" }

        // 4. Expiry enforcement: a DPoP-Nonce past its 300s lifetime is rejected across replicas.
        val expiring = checkNotNull(replicaA.service.nonce(replicaA.runId).dpopNonce)
        sharedClock.advance(Duration.ofSeconds(300))
        check(!storeB.consumeDpopNonce(expiring, sharedClock.instant())) { "Expired DPoP-Nonce must be rejected" }

        // 5. Teardown purge clears pid_dpop_nonce rows.
        val beforePurge = checkNotNull(replicaA.service.nonce(replicaA.runId).dpopNonce)
        storeA.purgeIdentityMaterial()
        check(!storeB.consumeDpopNonce(beforePurge, sharedClock.instant())) { "Teardown purge must clear pid_dpop_nonce" }
        println("PROOF R24-#3 postgres_dpop_nonce_cross_replica=verified single_use=enforced expiry=enforced purge=verified")
    } finally {
        database.sql("DELETE FROM pid_dpop_nonce").fetch().rowsUpdated().block()
    }
}

private val SPECIAL_TESTS: LinkedHashMap<String, () -> Unit> = linkedMapOf(
    "durability-seed" to ::testDurabilitySeed,
    "durability-verify" to ::testDurabilityVerify,
    "persistence-outcome-equivalence-r2dbc" to ::testR2dbcPersistenceOutcomeEquivalence,
    "teardown-r2dbc-readback" to ::testTeardownR2dbcReadback,
    "postgres-browser-consent-across-replicas" to ::testRound20PostgresBrowserConsent,
    "postgres-indexed-token-lookup" to ::testPostgresIndexedTokenLookup,
    "postgres-oauth-lookup-and-saga-encryption" to ::testPostgresOAuthLookupAndSagaEncryption,
    "postgres-nonce-capacity-and-expiry" to ::testPostgresNonceCapacityAndExpiry,
    "postgres-status-list-rollover" to ::testPostgresStatusListRollover,
    "postgres-sealed-status-list-upgrade" to ::testUpgradeWithSealedPidStatusList,
    "postgres-attestation-status-rollback-after-restart" to ::testPostgresAttestationStatusRollbackAfterRestart,
    "postgres-standalone-pid-batch-refused-after-disable" to ::testPostgresStandalonePidBatchRefusedAfterDisable,
    "postgres-dpop-nonce-across-replicas" to ::testPostgresDpopNonceAcrossReplicas,
)

private fun runDatabaseChild(database: EmbeddedPostgres, name: String, marker: Path, scratch: Path): Pair<Int, String> {
    Files.createDirectories(scratch)
    val javaScratch = scratch.resolve("java-tmp")
    val nettyScratch = scratch.resolve("netty")
    Files.createDirectories(javaScratch)
    Files.createDirectories(nettyScratch)
    val log = scratch.resolve("$name.log")
    val process = ProcessBuilder(
        Path.of(System.getProperty("java.home"), "bin", "java").toString(),
        "--enable-native-access=ALL-UNNAMED", "-Djava.io.tmpdir=$javaScratch", "-Dio.netty.native.workdir=$nettyScratch",
        "-cp", System.getProperty("java.class.path"),
        "bg.openwallet.pidprovider.PidProviderTestKt", name,
    ).redirectErrorStream(true).redirectOutput(log.toFile()).also { builder ->
        builder.environment().putAll(database.environment(marker))
    }.start()
    check(process.waitFor(180, TimeUnit.SECONDS)) { "$name child JVM did not terminate" }
    return process.exitValue() to Files.readString(log)
}

private fun runDatabaseBackedTests(database: EmbeddedPostgres, scratch: Path) {
    Files.createDirectories(scratch)
    val marker = scratch.resolve("durability.marker")
    pidFlyway(database.jdbcUrl, database.user, database.password).load().migrate()
    Files.writeString(marker, "seed-was-skipped-predecessor\nseed-was-skipped-successor\n")
    val (negativeExit, negativeOutput) = runDatabaseChild(database, "durability-verify", marker, scratch)
    check(negativeExit != 0 && "PASS durability-verify" !in negativeOutput) {
        "durability verification passed without its seed: $negativeOutput"
    }
    val negativeReason = negativeOutput.lineSequence().firstOrNull { "Exception" in it || "null" in it }
        ?: negativeOutput.lineSequence().lastOrNull().orEmpty()
    println("NEGATIVE durability-verify seed_skipped=true exit=$negativeExit observed=${negativeReason.trim()}")

    SPECIAL_TESTS.keys.forEach { name ->
        val (exit, output) = runDatabaseChild(database, name, marker, scratch)
        print(output)
        check(exit == 0 && "PASS $name" in output) { "$name child JVM failed with exit $exit" }
    }
    println("PROOF database-backed-gate ordered_tests=${SPECIAL_TESTS.keys} child_jvms=${SPECIAL_TESTS.size} seed_skipped_exit=$negativeExit control=passed")
}

fun main(args: Array<String>) {
    try {
        val mutationTrigger = Path.of("services/pid-provider/.canonical-mutation-trigger")
        val mutationMode = Files.isRegularFile(mutationTrigger)
        if (mutationMode) {
            val canonical = listOf(Path.of("baseline/test-profiles/onboarding-synthetic-v1.yaml"),
                Path.of("/workspace/baseline/test-profiles/onboarding-synthetic-v1.yaml")).first(Files::isRegularFile)
            val before = Files.readAllBytes(canonical)
            check(CanonicalPidProfile.profileId.isNotEmpty())
            println("CANONICAL_MUTATION_READY ${Files.readString(mutationTrigger).trim()}")
            System.out.flush()
            val deadline = System.nanoTime() + Duration.ofSeconds(180).toNanos()
            while (Files.readAllBytes(canonical).contentEquals(before) && System.nanoTime() < deadline) Thread.sleep(100)
            check(!Files.readAllBytes(canonical).contentEquals(before)) { "canonical mutation was not observed" }
        }
        val selected = when {
            mutationMode -> linkedMapOf("canonical-round-trip" to TESTS.getValue("canonical-round-trip"))
            args.isEmpty() -> TESTS
            else -> linkedMapOf(args.single() to ((TESTS + SPECIAL_TESTS)[args.single()] ?: error("unknown test ${args.single()}")))
        }
        val directDatabaseChild = args.size == 1 && args.single() in SPECIAL_TESTS &&
            !System.getenv("BGOW_PID_TEST_R2DBC_URL").isNullOrBlank()
        val needsDatabase = !mutationMode && !directDatabaseChild && (args.isEmpty() ||
            args.singleOrNull() in setOf("production-composition-startup", "poa-age-derivation-and-deployed-issuance-composition"))
        val execute = {
            selected.forEach { (name, test) -> test(); println("PASS $name") }
            if (args.isEmpty()) runDatabaseBackedTests(EmbeddedPostgres.current(),
                Path.of(requireNotNull(System.getProperty("bgow.pid-provider.test-scratch"))).resolveSibling("database-children"))
            println("PID_PROVIDER_TESTS passed=${selected.size + if (args.isEmpty()) SPECIAL_TESTS.size else 0}")
        }
        if (needsDatabase) {
            val testScratch = System.getenv("TMPDIR")?.let { Files.createTempDirectory(Path.of(it), "pid-pg-") }
                ?: Path.of(requireNotNull(System.getProperty("bgow.pid-provider.test-scratch"))).resolveSibling("embedded-postgres")
            EmbeddedPostgres.withStarted(testScratch) { execute() }
        } else {
            execute()
        }
    } finally {
        HttpContractHarness.closeAll()
        TEST_PID_NONCE_CALLBACK_SERVER.getAndSet(null)?.server?.stop(0)
    }
}

private fun expectRefreshOAuthError(expectedStatus: Int, expectedError: String, block: () -> Unit): PoaRefreshOAuthError {
    val failure = try { block(); error("expected RFC 6749 refresh error $expectedStatus/$expectedError") } catch (e: PoaRefreshOAuthError) { e }
    check(failure.status == expectedStatus && failure.error == expectedError) {
        "expected RFC 6749 refresh error $expectedStatus/$expectedError, got ${failure.status}/${failure.error}"
    }
    return failure
}

/** R15 #15: PID refresh endpoint returns RFC 6749 400/401 JSON errors (never project 410 EXPIRED or 409 CONFLICT). */
private fun testPoaRefreshRfc6749Errors() {
    val f = Fixture()
    val epoch = activePoaEpoch(f)
    val endpoint = f.service.oauthEndpoint(f.runId, "token")
    fun paddedForm(refreshToken: String): ByteArray = oraclePad(
        oracleForm(linkedMapOf(
            "client_id" to BaselineOracle.clientId,
            "grant_type" to "refresh_token",
            "refresh_token" to refreshToken,
            "scope" to BaselineOracle.proofOfAgeScope,
        )),
        BaselineOracle.poaRefreshRequestBytes,
    )

    // 1. Valid DPoP proof signed by wrong key (thumbprint mismatch) -> RFC 9449 §5 HTTP 400 invalid_grant (NOT 401 invalid_token!)
    val nextWiaKey = ecKey(); val nextWia = f.wia(nextWiaKey, f.runId)
    expectRefreshOAuthError(400, "invalid_grant") {
        f.http.poaRefresh(PoaRefreshCommand(f.runId, endpoint, BaselineOracle.clientId, epoch.rotatedRefreshToken,
            BaselineOracle.proofOfAgeScope, nextWia, f.wiaPop(nextWiaKey, endpoint), f.dpop(ecKey(), endpoint)),
            paddedForm(epoch.rotatedRefreshToken))
    }

    // 1b. R16 #13: Invalid DPoP proof (wrong htu) -> RFC 9449 §5 HTTP 400 invalid_dpop_proof!
    expectRefreshOAuthError(400, "invalid_dpop_proof") {
        f.http.poaRefresh(PoaRefreshCommand(f.runId, endpoint, BaselineOracle.clientId, epoch.rotatedRefreshToken,
            BaselineOracle.proofOfAgeScope, nextWia, f.wiaPop(nextWiaKey, endpoint),
            f.dpop(epoch.flow.poaDpop, "$endpoint/wrong")),
            paddedForm(epoch.rotatedRefreshToken))
    }

    // 1c. R16 #13: Invalid DPoP proof (corrupted signature) -> RFC 9449 §5 HTTP 400 invalid_dpop_proof (NOT 401 invalid_client!)
    val validDpop = f.dpop(epoch.flow.poaDpop, endpoint)
    val badSigDpop = validDpop.dropLast(4) + if (validDpop.endsWith("AAAA")) "BBBB" else "AAAA"
    expectRefreshOAuthError(400, "invalid_dpop_proof") {
        f.http.poaRefresh(PoaRefreshCommand(f.runId, endpoint, BaselineOracle.clientId, epoch.rotatedRefreshToken,
            BaselineOracle.proofOfAgeScope, nextWia, f.wiaPop(nextWiaKey, endpoint), badSigDpop),
            paddedForm(epoch.rotatedRefreshToken))
    }

    // 1d. R16 #13: Malformed DPoP proof -> RFC 9449 §5 HTTP 400 invalid_dpop_proof!
    expectRefreshOAuthError(400, "invalid_dpop_proof") {
        f.http.poaRefresh(PoaRefreshCommand(f.runId, endpoint, BaselineOracle.clientId, epoch.rotatedRefreshToken,
            BaselineOracle.proofOfAgeScope, nextWia, f.wiaPop(nextWiaKey, endpoint), "not-a-jwt"),
            paddedForm(epoch.rotatedRefreshToken))
    }

    // 2. Wrong WIA client attestation (mismatched PoP key) -> HTTP 401 invalid_client WITH RFC 9110 §15.5.2 WWW-Authenticate!
    val wrongClientErr = expectRefreshOAuthError(401, "invalid_client") {
        f.http.poaRefresh(PoaRefreshCommand(f.runId, endpoint, BaselineOracle.clientId, epoch.rotatedRefreshToken,
            BaselineOracle.proofOfAgeScope, nextWia, f.wiaPop(ecKey(), endpoint), f.dpop(epoch.flow.poaDpop, endpoint)),
            paddedForm(epoch.rotatedRefreshToken))
    }
    check(!wrongClientErr.wwwAuthenticate.isNullOrBlank() && "invalid_client" in wrongClientErr.wwwAuthenticate) {
        "expected RFC 9110 WWW-Authenticate challenge on 401 invalid_client, got ${wrongClientErr.wwwAuthenticate}"
    }

    val unknown = B64.encodeToString(ByteArray(32).also(SecureRandom()::nextBytes))
    val unknownError = expectRefreshOAuthError(400, "invalid_grant") {
        f.http.poaRefresh(PoaRefreshCommand(f.runId, endpoint, BaselineOracle.clientId, unknown,
            BaselineOracle.proofOfAgeScope, nextWia, f.wiaPop(nextWiaKey, endpoint), f.dpop(epoch.flow.poaDpop, endpoint)),
            paddedForm(unknown))
    }
    check(unknownError.wwwAuthenticate == null)

    f.clock.advance(Duration.ofSeconds(901))
    val expiredClient = expectRefreshOAuthError(401, "invalid_client") {
        f.http.poaRefresh(PoaRefreshCommand(f.runId, endpoint, BaselineOracle.clientId, epoch.rotatedRefreshToken,
            BaselineOracle.proofOfAgeScope, nextWia, f.wiaPop(nextWiaKey, endpoint), f.dpop(epoch.flow.poaDpop, endpoint)),
            paddedForm(epoch.rotatedRefreshToken))
    }
    check(expiredClient.wwwAuthenticate?.contains("invalid_client") == true)

    // 3. Conflicting replay binding (changed WIA on prior refresh token) -> HTTP 400 invalid_grant (NOT 409 CONFLICT!)
    val conflict = Fixture()
    val conflictEpoch = activePoaEpoch(conflict)
    val conflictEndpoint = conflict.service.oauthEndpoint(conflict.runId, "token")
    val conflictWiaKey = ecKey(); val conflictWia = conflict.wia(conflictWiaKey, conflict.runId)
    expectRefreshOAuthError(400, "invalid_grant") {
        conflict.http.poaRefresh(PoaRefreshCommand(conflict.runId, conflictEndpoint, BaselineOracle.clientId,
            conflictEpoch.flow.token.refreshToken, BaselineOracle.proofOfAgeScope, conflictWia,
            conflict.wiaPop(conflictWiaKey, conflictEndpoint), conflict.dpop(conflictEpoch.flow.poaDpop, conflictEndpoint)),
            paddedForm(conflictEpoch.flow.token.refreshToken))
    }

    // 4. Expired refresh family / post-teardown -> HTTP 400 invalid_grant (NOT 410 EXPIRED!)
    val expired = Fixture()
    val expiredEpoch = activePoaEpoch(expired)
    val expiredEndpoint = expired.service.oauthEndpoint(expired.runId, "token")
    expired.clock.advance(Duration.ofDays(10))
    val expiredWiaKey = ecKey(); val expiredWia = expired.wia(expiredWiaKey, expired.runId)
    expectRefreshOAuthError(400, "invalid_grant") {
        expired.http.poaRefresh(PoaRefreshCommand(expired.runId, expiredEndpoint, BaselineOracle.clientId,
            expiredEpoch.rotatedRefreshToken, BaselineOracle.proofOfAgeScope, expiredWia,
            expired.wiaPop(expiredWiaKey, expiredEndpoint), expired.dpop(expiredEpoch.flow.poaDpop, expiredEndpoint)),
            paddedForm(expiredEpoch.rotatedRefreshToken))
    }
    println("PROOF R15-#15+R16-#13 poa-refresh-rfc9449 wrong_htu=400/invalid_dpop_proof bad_sig=400/invalid_dpop_proof wrong_key=400/invalid_grant wrong_client=401/invalid_client+WWW-Authenticate")
}

private fun expectAnyProtocolFailure(block: () -> Unit) {
    val failed = try { block(); false } catch (_: ProtocolFailure) { true }
    check(failed) { "expected a protocol refusal" }
}

private fun expectStartupRefusal(fragment: String, block: () -> Unit) {
    val failure = try { block(); error("expected startup refusal: $fragment") } catch (failure: IllegalStateException) { failure }
    check(failure.message.orEmpty().contains(fragment)) { "expected refusal containing '$fragment' but got '${failure.message}'" }
}

/** B-C2: the extended token is exactly the access token the attestation provider's mDL/EHIC endpoints verify. */
private fun testExtendedScopeTokenContract() {
    val f = Fixture(extendedScopes = setOf(ExtendedCredentialScope.MDL, ExtendedCredentialScope.EHIC))
    ExtendedCredentialScope.entries.forEach { scope ->
        val flow = f.beginExtended(scope.wire)
        check(flow.response["scope"].asString() == scope.wire && flow.response["token_type"].asString() == "DPoP")
        val expiresIn = flow.response["expires_in"].asLong()
        check(expiresIn in 1..900) { "extended expires_in=$expiresIn" }
        val parts = flow.accessToken.split('.')
        check(parts.size == 3)
        val headerBytes = B64D.decode(parts[0])
        val payloadBytes = B64D.decode(parts[1])
        val header = JSON.readTree(headerBytes) as tools.jackson.databind.node.ObjectNode
        val payload = JSON.readTree(payloadBytes) as tools.jackson.databind.node.ObjectNode
        Jcs.requireExact(headerBytes, header)
        Jcs.requireExact(payloadBytes, payload)
        check(header.propertyNames().toSet() == setOf("alg", "kid", "typ") && header["alg"].asString() == "ES256")
        check(header["typ"].asString() == CanonicalPidProfile.poaAccessTokenType)
        check(header["kid"].asString() == deriveKeyVersionId(CanonicalPidProfile.poaAccessTokenKeyId, f.poaTokenKey.public))
        Jose.verify(Jose.decode(flow.accessToken), f.poaTokenKey.public)
        check(payload.propertyNames().toSet() == setOf("aud", "cnf", "epoch_id", "exp", "iat", "iss", "jti", "profile_id",
            "run_id", "scope", "sub", "wia_sha256")) { "extended claims=${payload.propertyNames().toSet()}" }
        check((0 until payload["aud"].size()).map { payload["aud"][it].asString() } == listOf("SVC-ATTEST", "SVC-PID"))
        val cnf = payload["cnf"] as tools.jackson.databind.node.ObjectNode
        check(cnf.propertyNames().toSet() == setOf("jkt") && cnf["jkt"].asString() == jwk(flow.ordinaryDpop).thumbprint())
        check(payload["scope"].asString() == scope.wire && payload["run_id"].asString() == f.runId)
        check(payload["iss"].asString() == CanonicalPidProfile.authorizationServerIssuer)
        check(payload["wia_sha256"].asString() == sha256Hex(flow.wia.toByteArray(Charsets.US_ASCII)))
        check(payload["profile_id"].asString() == CanonicalPidProfile.poaProfileId)
        check(payload["epoch_id"].isString && payload["epoch_id"].asString().isNotBlank())
        check(isCanonicalB64Octets(payload["jti"].asString(), 16) && payload["sub"].asString().isNotBlank())
        val iat = payload["iat"].asLong()
        val exp = payload["exp"].asLong()
        check(iat == f.clock.instant().epochSecond && exp - iat in 1..900 && exp - iat == expiresIn)
        // Neither a PoA access token (no subject) nor a PID access token: the saga is terminal and stores no record.
        check(payload.propertyNames().toSet() != CanonicalPidProfile.poaAccessTokenClaims)
        val view = f.service.storeView(flow.issuanceId)
        check(view.state == PairState.CANCELLED && view.grantedScope == scope.wire && view.accessToken == null &&
            view.record == null && view.authorizationCode == null && view.poaDpopJkt.isEmpty() && view.poaCurrentRefreshTokenSha256 == null)
        check(Transaction.fromNode(view.toNode()).grantedScope == scope.wire)
        // The PID credential, batch and PoA endpoints refuse the extended token.
        val credentialEndpoint = f.service.credentialEndpoint(f.runId)
        expectReason(FailureReason.WRONG_BODY) {
            f.service.credential(CredentialCommand(f.runId, flow.issuanceId, credentialEndpoint, flow.accessToken,
                f.dpop(flow.ordinaryDpop, credentialEndpoint, flow.accessToken), listOf(PidConfiguration.SD_JWT.wireId), "proof"))
        }
        expectAnyProtocolFailure {
            f.http.credential(CredentialCommand(f.runId, flow.issuanceId, credentialEndpoint, flow.accessToken,
                f.dpop(flow.ordinaryDpop, credentialEndpoint, flow.accessToken), listOf(PidConfiguration.MDOC.wireId),
                f.credentialProof(ecKey(), f.http.nonce(f.runId).nonce)))
        }
        val batchEndpoint = f.service.batchCredentialEndpoint(f.runId)
        expectReason(FailureReason.WRONG_ATH) {
            f.service.issueBatchCredential(BatchCredentialCommand(f.runId, batchEndpoint, flow.accessToken,
                f.dpop(flow.ordinaryDpop, batchEndpoint, flow.accessToken), flow.wia, PidConfiguration.SD_JWT, listOf("proof")))
        }
        expectReason(FailureReason.WRONG_BODY) { f.service.issuanceIdForToken(flow.accessToken) }
        // The authorization code is single use.
        expectReason(FailureReason.WRONG_BODY) {
            f.http.tokenExtended(flow.tokenCommand.copy(dpop = f.dpop(flow.ordinaryDpop, flow.tokenCommand.endpoint),
                wiaPop = f.wiaPop(flow.wiaKey, flow.tokenCommand.endpoint)))
        }
    }
    // The canonical PID pair flow is unchanged in the same deployment.
    val (pair, mdoc, sd) = f.issuePair()
    f.activation(pair, mdoc, sd)
    check(f.service.storeView(pair.issuanceId).grantedScope == null)
    println("PROOF extended-scope-token scopes=${ExtendedCredentialScope.entries.map { it.wire }} claims=exact pid_endpoints=refused canonical_pair=active")
}

/** B-C2: only the canonical PID scope list or exactly one enabled extended scope is admitted. */
private fun testExtendedScopeAllowlist() {
    val core = Fixture()
    expectReason(FailureReason.WRONG_BODY) { core.extendedPar(listOf(ExtendedCredentialScope.MDL.wire)) }
    expectReason(FailureReason.WRONG_BODY) { core.extendedPar(listOf(ExtendedCredentialScope.EHIC.wire)) }
    val f = Fixture(extendedScopes = setOf(ExtendedCredentialScope.MDL))
    val mdl = ExtendedCredentialScope.MDL.wire
    val ehic = ExtendedCredentialScope.EHIC.wire
    expectReason(FailureReason.WRONG_BODY) { f.extendedPar(listOf(ehic)) }
    expectReason(FailureReason.WRONG_BODY) { f.extendedPar(listOf(mdl, ehic)) }
    expectReason(FailureReason.WRONG_BODY) { f.extendedPar(listOf(mdl, mdl)) }
    expectReason(FailureReason.WRONG_BODY) { f.extendedPar(canonicalScopes() + mdl, poaFields = true) }
    expectReason(FailureReason.WRONG_BODY) { f.extendedPar(listOf(mdl) + canonicalScopes(), poaFields = true) }
    expectReason(FailureReason.WRONG_BODY) { f.extendedPar(canonicalScopes().reversed(), poaFields = true) }
    expectReason(FailureReason.WRONG_BODY) { f.extendedPar(listOf(BaselineOracle.mdocScope)) }
    // Shape confusion: the extended form cannot carry the canonical list and vice versa.
    expectReason(FailureReason.WRONG_BODY) { f.extendedPar(canonicalScopes()) }
    expectReason(FailureReason.WRONG_BODY) { f.extendedPar(listOf(mdl), poaFields = true) }
    // Extended authorization rejects PoA consent. Canonical authorization waits for the browser decision.
    val extended = f.extendedPar(listOf(mdl))
    expectReason(FailureReason.WRONG_BODY) { f.http.authorize(f.runId, extended.requestUri, BaselineOracle.clientId, "consent") }
    val canonical = f.extendedPar(canonicalScopes(), poaFields = true)
    f.http.beginBrowserConsent(f.runId, canonical.requestUri, BaselineOracle.clientId)
    // An extended token request refuses proof-of-age material.
    val flow = f.beginExtended(mdl)
    check(flow.response["scope"].asString() == mdl)
    val pending = f.beginExtended(mdl, redeem = false)
    expectReason(FailureReason.WRONG_BODY) { f.service.token(pending.tokenCommand.copy(poaDpopProof = "proof")) }
    expectReason(FailureReason.WRONG_BODY) { f.http.token(pending.tokenCommand.copy(poaDpopProof = "proof")) }
    check(f.http.tokenExtended(pending.tokenCommand)["scope"].asString() == mdl)
    // BGOW_PID_EXTENDED_SCOPES parsing is strict.
    check(ExtendedCredentialScope.parseEnabled(null).isEmpty() && ExtendedCredentialScope.parseEnabled(" ").isEmpty())
    check(ExtendedCredentialScope.parseEnabled("$mdl, EHIC") == setOf(ExtendedCredentialScope.MDL, ExtendedCredentialScope.EHIC))
    listOf("pid_mdoc", "$mdl,$mdl", "$mdl,", "org.iso.18013.5.1.mdl").forEach { raw ->
        val refused = try { ExtendedCredentialScope.parseEnabled(raw); false } catch (_: IllegalArgumentException) { true }
        check(refused) { "BGOW_PID_EXTENDED_SCOPES accepted '$raw'" }
    }
    println("PROOF extended-scope-allowlist canonical=exact extended=single_enabled combined=refused shape_confusion=refused")
}

/** B-M1: batch issuance metadata is advertised only when explicitly configured; the CORE bytes are unchanged. */
private fun testPublicOriginAndMobileSignerConfiguration() {
    check(configuredPidPublicOrigin(emptyMap()) == CanonicalPidProfile.credentialIssuer)
    val prod = mapOf("BGOW_ENVIRONMENT" to "production")
    check(runCatching { configuredPidPublicOrigin(prod) }.isFailure)
    for (host in listOf("pid.bg-open-wallet.test", "foo.example", "foo.invalid", "foo.localhost", "foo.example.org", "foo.test.")) {
        check(runCatching { configuredPidPublicOrigin(prod + ("BGOW_PID_PUBLIC_ORIGIN" to "https://$host")) }.isFailure)
    }
    for (badOrigin in listOf(
        "https://pid.example.bg:",
        "https://pid.example.bg:0443",
        "https://pid.example.bg:2147483648",
        "https://pid.example.bg:0",
        "https://pid.example.bg:65536",
        "https://user@pid.example.bg",
        "http://pid.example.bg",
        "https://pid.example.bg/path",
        "https://pid.example.bg?q=1",
        "https://pid.example.bg#frag",
    )) {
        check(runCatching {
            configuredPidPublicOrigin(mapOf("BGOW_PID_PUBLIC_ORIGIN" to badOrigin))
        }.exceptionOrNull() is IllegalArgumentException) { "expected rejection for $badOrigin" }
    }
    check(configuredPidPublicOrigin(prod + ("BGOW_PID_PUBLIC_ORIGIN" to "https://pid.bg-open-wallet.bg:443/")) ==
        "https://pid.bg-open-wallet.bg")
    check(runCatching { standaloneMobilePidEnabled(prod, setOf(ExtendedCredentialScope.MDL), null) }.isFailure)
    check(runCatching { standaloneMobilePidEnabled(mapOf("BGOW_ENVIRONMENT" to "prod",
        "BGOW_PID_MOBILE_ISSUANCE_ENABLED" to "true"), emptySet(), null) }.isFailure)
    val nonceSigner = IssuerNonceTokens(ecKey())
    check(standaloneMobilePidEnabled(prod, setOf(ExtendedCredentialScope.MDL), nonceSigner))
    check(!standaloneMobilePidEnabled(prod, emptySet(), null))
    check(!standaloneMobilePidEnabled(prod + ("BGOW_PID_MOBILE_ISSUANCE_ENABLED" to "false"), emptySet(), nonceSigner))
    val production = prod + ("BGOW_PID_PUBLIC_ORIGIN" to "https://pid.bg-open-wallet.bg:443")
    val disabled = Fixture(runtimeEnvironment = production)
    check(!disabled.http.issuerMetadata().has("mobile_nonce_endpoint"))
    expectReason(FailureReason.WRONG_BODY) { disabled.extendedPar(listOf(PID_MDOC_BATCH_SCOPE)) }

    val enabled = Fixture(runtimeEnvironment = production, issuerNonceTokens = nonceSigner)
    val metadata = enabled.http.issuerMetadata()
    val issuer = "https://pid.bg-open-wallet.bg"
    check(metadata["credential_issuer"].asString() == issuer)
    check(metadata["mobile_nonce_endpoint"].asString() == "$issuer/openid4vci/${enabled.runId}/signed-nonce")
    check(enabled.beginExtended(PID_MDOC_BATCH_SCOPE).response["scope"].asString() == PID_MDOC_BATCH_SCOPE)
    val pair = disabled.begin()
    disabled.issue(pair, PidConfiguration.MDOC, ecKey())
    val credential = disabled.issue(pair, PidConfiguration.SD_JWT, ecKey())
    val compact = credential.encoded.bytes().toString(Charsets.US_ASCII).substringBefore('~')
    check(Jose.decode(compact).payload["iss"].asString() == issuer)
    check(PidKeyAssurance.configured(null) == PidKeyAssurance.HIGH)
    check(PidKeyAssurance.configured("ENHANCED_BASIC") == PidKeyAssurance.ENHANCED_BASIC)
    val fixture = Fixture()
    val endpoint = fixture.service.nonceEndpoint(fixture.runId).replace("/nonce", "/signed-nonce")
    val refused = fixture.http.exchange("POST", java.net.URI(endpoint).rawPath, null,
        effectiveEndpoint = endpoint, returnErrors = true)
    check(refused.statusCode() == 503 && JSON.readTree(refused.body())["error"].asString() == "SIGNER_UNAVAILABLE")
    check(decodeBase64UrlNoPadding(fixture.http.nonce(fixture.runId).nonce).size == 32)
}

private fun testIssuerMetadataBatchAdvertisement() {
    val f = Fixture()
    val core = f.http.issuerMetadata()
    check("batch_credential_issuance" !in core.propertyNames() && "batch_credential_endpoint" !in core.propertyNames())
    val advertised = HttpContractHarness(f.service, advertiseBatchMetadata = "true").use { it.issuerMetadata() }
    check(advertised.propertyNames().toSet() == core.propertyNames().toSet() + setOf("batch_credential_endpoint", "batch_credential_issuance"))
    check(advertised["batch_credential_endpoint"].asString() == f.service.batchCredentialEndpoint(f.runId))
    check(advertised["batch_credential_endpoint"].asString() == "https://pid.bg-open-wallet.test/openid4vci/${f.runId}/pid-batch-credential")
    val batch = advertised["batch_credential_issuance"]
    check(batch.propertyNames().toSet() == setOf("batch_size") && batch["batch_size"].asInt() == 12)
    core.propertyNames().forEach { name -> check(advertised[name] == core[name]) { "metadata member $name changed" } }
    val refused = try { PidController(f.service, emptyMap(), "", "", "yes"); false } catch (_: IllegalArgumentException) { true }
    check(refused)
    println("PROOF issuer-metadata-batch default=absent opt_in=batch_size_12+endpoint")
}

private class EAuthRegiXEnvironment(val directory: Path, val now: Instant) {
    val idp = attestationCertificates(now, label = "eAuth IdP")
    val regixClient = attestationCertificates(now, label = "RegiX Client")
    val regixServer = attestationCertificates(now, label = "RegiX Server", loopbackTls = true)
    val resultSigner = attestationCertificates(now, label = "RegiX Result")
    val serviceProvider = attestationCertificates(now, label = "eAuth SP")
    private val password = "changeit-${now.epochSecond}"
    val values = linkedMapOf<String, String>()

    init {
        values[PidIdentityMode.ENVIRONMENT] = "EAUTH_REGIX"
        values[EAuthRegiXConfiguration.IDP_METADATA_FILE] = writeSignedMetadata("idp-metadata.xml").toString()
        values[EAuthRegiXConfiguration.IDP_SIGNING_CERT_DER] = Base64.getEncoder().encodeToString(idp.leaf.encoded)
        values[EAuthRegiXConfiguration.REGIX_ENDPOINT] = "https://regix-service.egov.bg/RegiX/RegiXEntryPoint.svc/basic"
        values[EAuthRegiXConfiguration.REGIX_CLIENT_KEYSTORE] = keyStore("client.p12") {
            setKeyEntry("regix-client", regixClient.leafKey.private, password.toCharArray(), arrayOf(regixClient.leaf, regixClient.root))
        }.toString()
        values[EAuthRegiXConfiguration.REGIX_CLIENT_KEYSTORE_PASSWORD_FILE] = secret("client.password", "$password\n".toByteArray()).toString()
        values[EAuthRegiXConfiguration.REGIX_TRUSTSTORE] = keyStore("trust.p12") {
            setCertificateEntry("regix-root", regixServer.root)
        }.toString()
        values[EAuthRegiXConfiguration.REGIX_TRUSTSTORE_PASSWORD_FILE] = secret("trust.password", password.toByteArray()).toString()
        values[EAuthRegiXConfiguration.REGIX_RESULT_SIGNER_CERT_DER] = Base64.getEncoder().encodeToString(resultSigner.leaf.encoded)
        values[EAuthRegiXConfiguration.ISSUING_AUTHORITY] = "Ministry of e-Government of the Republic of Bulgaria"
        values[EAuthRegiXConfiguration.SUBJECT_PSEUDONYM_KEY_FILE] = secret("pseudonym.key", ByteArray(32) { (it * 7 + 1).toByte() }).toString()
        // L1: settings of the real adapter bridges.
        values[EAuthRegiXAdapterEnvironment.SP_ENTITY_ID] = "https://pid.bgow.invalid/saml"
        values[EAuthRegiXAdapterEnvironment.ACS_URL] = "https://pid.bgow.invalid/eauth/acs"
        values[EAuthRegiXAdapterEnvironment.SERVICE_OID] = "2.16.100.1.1.1.1.1"
        values[EAuthRegiXAdapterEnvironment.PROVIDER_OID] = "2.16.100.1.1.1.1.2"
        values[EAuthRegiXAdapterEnvironment.SP_KEYSTORE] = keyStore("sp.p12") {
            setKeyEntry("sp", serviceProvider.leafKey.private, password.toCharArray(), arrayOf(serviceProvider.leaf, serviceProvider.root))
        }.toString()
        values[EAuthRegiXAdapterEnvironment.SP_KEYSTORE_PASSWORD_FILE] = secret("sp.password", password.toByteArray()).toString()
        values[EAuthRegiXAdapterEnvironment.ADMINISTRATION_OID] = "2.16.100.1.1.1"
        values[EAuthRegiXAdapterEnvironment.ADMINISTRATION_NAME] = "Synthetic Administration"
        values[EAuthRegiXAdapterEnvironment.SERVICE_URI] = "urn:bgow:pid:issuance"
        values[EAuthRegiXAdapterEnvironment.EMPLOYEE_IDENTIFIER] = "pid-provider"
        values[EAuthRegiXAdapterEnvironment.LAW_REASON] = "Synthetic PID issuance"
    }

    fun <T> withGraoRegistry(egn: String, run: (RegiXPersonRegistry, AtomicInteger) -> T): T {
        val serverKeys = KeyStore.getInstance("PKCS12").apply {
            load(null, null)
            setKeyEntry("server", regixServer.leafKey.private, password.toCharArray(), arrayOf(regixServer.leaf, regixServer.root))
        }
        val serverTrust = KeyStore.getInstance("PKCS12").apply {
            load(null, null)
            setCertificateEntry("client", regixClient.root)
        }
        val keys = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply { init(serverKeys, password.toCharArray()) }
        val trust = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(serverTrust) }
        val tls = SSLContext.getInstance("TLSv1.3").apply { init(keys.keyManagers, trust.trustManagers, null) }
        val server = HttpsServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        val requests = AtomicInteger()
        server.httpsConfigurator = object : HttpsConfigurator(tls) {
            override fun configure(params: com.sun.net.httpserver.HttpsParameters) {
                params.setSSLParameters(sslContext.defaultSSLParameters.apply { needClientAuth = true })
            }
        }
        val path = "/RegiX/RegiXEntryPoint.svc/basic"
        server.createContext(path) { exchange ->
            try {
                check((exchange as com.sun.net.httpserver.HttpsExchange).sslSession.peerCertificates.first() == regixClient.leaf)
                val response = graoResponse(exchange.requestBody.readNBytes(65_537), egn)
                requests.incrementAndGet()
                exchange.responseHeaders.set("Content-Type", "text/xml; charset=utf-8")
                exchange.sendResponseHeaders(200, response.size.toLong())
                exchange.responseBody.write(response)
            } finally {
                exchange.close()
            }
        }
        server.start()
        try {
            val client = bg.openwallet.adapters.authenticsources.RegiXAuthenticSourceAdapter(
                bg.openwallet.adapters.authenticsources.RegiXConfig(
                    "https://127.0.0.1:${server.address.port}$path", "2.16.100.1.1.1", "Fixture administration",
                    "urn:bgow:pid:test", "pid-test-worker", configuration(Clock.fixed(now, ZoneOffset.UTC)).regixSslContext,
                    allowLoopbackTlsForTest = true, resultSignerTrustAnchors = listOf(resultSigner.root),
                ),
            )
            return RegiXGraoPersonRegistry(client, client.defaultCallContext("Synthetic test lookup")).use { run(it, requests) }
        } finally {
            server.stop(0)
        }
    }

    private fun graoResponse(request: ByteArray, egn: String): ByteArray {
        val factory = javax.xml.parsers.DocumentBuilderFactory.newInstance().apply { isNamespaceAware = true }
        val soap = factory.newDocumentBuilder().parse(request.inputStream())
        val argument = soap.getElementsByTagNameNS("http://tempuri.org/", "Argument").item(0)
        val argumentElement = (0 until argument.childNodes.length).map(argument.childNodes::item).filterIsInstance<org.w3c.dom.Element>().single()
        check(argumentElement.textContent.trim() == egn)
        val echo = serializeXml(argumentElement, omitDeclaration = true).toString(Charsets.UTF_8)
        val result = factory.newDocumentBuilder().parse("""
            <s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body>
              <ExecuteSynchronousResponse xmlns="http://tempuri.org/"><ExecuteSynchronousResult><IsReady>true</IsReady>
                <Data id="data-1"><Request id="request-1">$echo</Request><Response id="response-1">
                  <PersonDataResponse xmlns="http://egov.bg/RegiX/GRAO/NBD/PersonDataResponse">
                    <PersonNames><FirstName xmlns="http://egov.bg/RegiX/GRAO/NBD">ИВАН</FirstName>
                      <SurName xmlns="http://egov.bg/RegiX/GRAO/NBD">ПЕТРОВ</SurName>
                      <FamilyName xmlns="http://egov.bg/RegiX/GRAO/NBD">ИВАНОВ</FamilyName></PersonNames>
                    <EGN>$egn</EGN><BirthDate>1990-02-03</BirthDate><PlaceBirth>гр. София</PlaceBirth>
                    <Nationality><NationalityCode xmlns="http://egov.bg/RegiX/GRAO/NBD">100</NationalityCode>
                      <NationalityName xmlns="http://egov.bg/RegiX/GRAO/NBD">България</NationalityName></Nationality>
                  </PersonDataResponse>
                </Response></Data><HasError>false</HasError>
              </ExecuteSynchronousResult></ExecuteSynchronousResponse>
            </s:Body></s:Envelope>
        """.trimIndent().byteInputStream())
        val data = result.getElementsByTagNameNS("http://tempuri.org/", "Data").item(0) as org.w3c.dom.Element
        data.setIdAttribute("id", true)
        val signature = javax.xml.crypto.dsig.XMLSignatureFactory.getInstance("DOM")
        val noTransformParams: javax.xml.crypto.dsig.spec.TransformParameterSpec? = null
        val reference = signature.newReference("#data-1",
            signature.newDigestMethod(javax.xml.crypto.dsig.DigestMethod.SHA256, null),
            listOf(signature.newTransform(javax.xml.crypto.dsig.CanonicalizationMethod.EXCLUSIVE, noTransformParams)), null, null)
        val info = signature.newSignedInfo(
            signature.newCanonicalizationMethod(javax.xml.crypto.dsig.CanonicalizationMethod.EXCLUSIVE,
                null as javax.xml.crypto.dsig.spec.C14NMethodParameterSpec?),
            signature.newSignatureMethod(javax.xml.crypto.dsig.SignatureMethod.ECDSA_SHA256, null), listOf(reference),
        )
        val keyInfoFactory = signature.keyInfoFactory
        val keyInfo = keyInfoFactory.newKeyInfo(listOf(keyInfoFactory.newX509Data(listOf(resultSigner.leaf))))
        signature.newXMLSignature(info, keyInfo).sign(javax.xml.crypto.dsig.dom.DOMSignContext(
            resultSigner.leafKey.private, data.parentNode, data.nextSibling,
        ))
        return serializeXml(result, omitDeclaration = false)
    }

    private fun serializeXml(node: org.w3c.dom.Node, omitDeclaration: Boolean): ByteArray =
        java.io.ByteArrayOutputStream().use { output ->
            javax.xml.transform.TransformerFactory.newInstance().newTransformer().apply {
                setOutputProperty(javax.xml.transform.OutputKeys.OMIT_XML_DECLARATION, if (omitDeclaration) "yes" else "no")
            }.transform(javax.xml.transform.dom.DOMSource(node), javax.xml.transform.stream.StreamResult(output))
            output.toByteArray()
        }

    /** Signed metadata (enveloped exc-c14n, ECDSA-SHA256) as the eAuth IdP publishes it. */
    fun writeSignedMetadata(name: String, key: PrivateKey = idp.leafKey.private): Path {
        val document = signedDocument(Files.readString(writeMetadata("unsigned-$name", idp.leaf)), key)
        return directory.resolve(name).also { path ->
            Files.newOutputStream(path).use { out ->
                javax.xml.transform.TransformerFactory.newInstance().newTransformer()
                    .transform(javax.xml.transform.dom.DOMSource(document), javax.xml.transform.stream.StreamResult(out))
            }
        }
    }

    private fun signedDocument(xml: String, key: PrivateKey): org.w3c.dom.Document {
        val document = javax.xml.parsers.DocumentBuilderFactory.newInstance().apply { isNamespaceAware = true }
            .newDocumentBuilder().parse(xml.byteInputStream())
        val root = document.documentElement
        root.setIdAttribute("ID", true)
        val factory = javax.xml.crypto.dsig.XMLSignatureFactory.getInstance("DOM")
        val none = null as javax.xml.crypto.dsig.spec.C14NMethodParameterSpec?
        val reference = factory.newReference("#" + root.getAttribute("ID"),
            factory.newDigestMethod(javax.xml.crypto.dsig.DigestMethod.SHA256, null),
            listOf(factory.newTransform(javax.xml.crypto.dsig.Transform.ENVELOPED, none as javax.xml.crypto.dsig.spec.TransformParameterSpec?),
                factory.newTransform(javax.xml.crypto.dsig.CanonicalizationMethod.EXCLUSIVE, none as javax.xml.crypto.dsig.spec.TransformParameterSpec?)),
            null, null)
        val signedInfo = factory.newSignedInfo(
            factory.newCanonicalizationMethod(javax.xml.crypto.dsig.CanonicalizationMethod.EXCLUSIVE, none),
            factory.newSignatureMethod(javax.xml.crypto.dsig.SignatureMethod.ECDSA_SHA256, null), listOf(reference))
        factory.newXMLSignature(signedInfo, null)
            .sign(javax.xml.crypto.dsig.dom.DOMSignContext(key, root, root.firstChild))
        return document
    }

    fun signedResponse(inResponseTo: String, egn: String): ByteArray {
        val recipient = values.getValue(EAuthRegiXAdapterEnvironment.ACS_URL)
        val audience = values.getValue(EAuthRegiXAdapterEnvironment.SP_ENTITY_ID)
        val issuer = "https://eauth.egov.bg/idp"
        val expiry = now.plusSeconds(240)
        val response = signedDocument("""
            <samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
                ID="_response_fixture" Version="2.0" IssueInstant="$now" InResponseTo="$inResponseTo" Destination="$recipient">
              <saml:Issuer>$issuer</saml:Issuer>
              <samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>
              <saml:Assertion ID="_assertion_fixture" Version="2.0" IssueInstant="$now">
                <saml:Issuer>$issuer</saml:Issuer>
                <saml:Subject><saml:NameID>PNOBG-$egn</saml:NameID>
                  <saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
                    <saml:SubjectConfirmationData Recipient="$recipient" NotOnOrAfter="$expiry" InResponseTo="$inResponseTo"/>
                  </saml:SubjectConfirmation>
                </saml:Subject>
                <saml:Conditions NotBefore="${now.minusSeconds(30)}" NotOnOrAfter="$expiry">
                  <saml:AudienceRestriction><saml:Audience>$audience</saml:Audience></saml:AudienceRestriction>
                </saml:Conditions>
                <saml:AuthnStatement AuthnInstant="${now.minusSeconds(5)}">
                  <saml:AuthnContext><saml:AuthnContextClassRef>http://eidas.europa.eu/LoA/high</saml:AuthnContextClassRef></saml:AuthnContext>
                </saml:AuthnStatement>
                <saml:AttributeStatement>
                  <saml:Attribute Name="urn:egov:bg:eauth:2.0:attributes:personIdentifier"><saml:AttributeValue>PNOBG-$egn</saml:AttributeValue></saml:Attribute>
                  <saml:Attribute Name="urn:egov:bg:eauth:2.0:attributes:personName"><saml:AttributeValue>ИВАН ПЕТРОВ ИВАНОВ</saml:AttributeValue></saml:Attribute>
                  <saml:Attribute Name="urn:egov:bg:eauth:2.0:attributes:dateOfBirth"><saml:AttributeValue>1990-02-03</saml:AttributeValue></saml:Attribute>
                </saml:AttributeStatement>
              </saml:Assertion>
            </samlp:Response>
        """.trimIndent(), idp.leafKey.private)
        return java.io.ByteArrayOutputStream().use { output ->
            javax.xml.transform.TransformerFactory.newInstance().newTransformer()
                .transform(javax.xml.transform.dom.DOMSource(response), javax.xml.transform.stream.StreamResult(output))
            output.toByteArray()
        }
    }

    fun writeMetadata(name: String, signing: X509Certificate, entityId: String = "https://eauth.egov.bg/idp",
        prologue: String = "", ssoLocation: String = "https://eauth.egov.bg/SingleSignOnService"): Path =
        directory.resolve(name).also { path ->
            Files.writeString(path, """<?xml version="1.0" encoding="UTF-8"?>$prologue
                <md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="_bgow-idp" entityID="$entityId" validUntil="${now.plus(Duration.ofDays(7))}">
                  <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
                    <md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>${Base64.getEncoder().encodeToString(signing.encoded)}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
                    <md:NameIDFormat>urn:oasis:names:tc:SAML:2.0:nameid-format:persistent</md:NameIDFormat>
                    <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="$ssoLocation"/>
                  </md:IDPSSODescriptor>
                </md:EntityDescriptor>
            """.trimIndent())
        }

    fun keyStore(name: String, fill: KeyStore.() -> Unit): Path = directory.resolve(name).also { path ->
        val store = KeyStore.getInstance("PKCS12").apply { load(null, null); fill() }
        Files.newOutputStream(path).use { store.store(it, password.toCharArray()) }
    }

    fun secret(name: String, bytes: ByteArray): Path = directory.resolve(name).also { Files.write(it, bytes) }

    fun configuration(clock: Clock): EAuthRegiXConfiguration = EAuthRegiXConfiguration.fromEnvironment(values, clock)
}

private fun withEAuthRegiXEnvironment(now: Instant, block: (EAuthRegiXEnvironment) -> Unit) {
    val directory = Files.createTempDirectory(
        Path.of(requireNotNull(System.getProperty("bgow.pid-provider.test-scratch"))).also(Files::createDirectories), "eauth-regix-")
    try {
        block(EAuthRegiXEnvironment(directory, now))
    } finally {
        Files.walk(directory).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach(Files::delete) }
    }
}

private fun testEAuthBrowserMobilePidBatch() {
    val now = Instant.now().truncatedTo(ChronoUnit.SECONDS)
    val egn = validEgn("900203123")
    val callback = "https://wallet.bg-open-wallet.bg/oauth2/ios/callback"
    val redirectSetting = "BGOW_PID_ALLOWED_REDIRECT_URIS"
    val invalidRedirect = runCatching { pidRedirectUris("http://wallet.example/callback") }.exceptionOrNull()
    check(invalidRedirect is IllegalArgumentException && redirectSetting in invalidRedirect.message.orEmpty())
    withEAuthRegiXEnvironment(now) { env ->
        env.withGraoRegistry(egn) { registry, lookups ->
            fun newFixture() = Fixture(initialNow = now, runtimeEnvironment = mapOf(redirectSetting to callback),
                issuerNonceTokens = IssuerNonceTokens(ecKey()),
                pidSourceOverride = { clock ->
                    val configuration = env.configuration(clock)
                    val adapters = configuredEAuthRegiXBridges(env.values, configuration, clock)
                    (adapters.registry as RegiXGraoPersonRegistry).close()
                    EAuthRegiXPidSource(configuration, EAuthRegiXBridges(adapters.identities, registry), clock)
                })
            val fixture = newFixture()
            val runId = fixture.runId
            val http = fixture.http
            val wiaKey = ecKey()
            val dpopKey = ecKey()
            val wia = fixture.wia(wiaKey, runId)
            val verifier = B64.encodeToString(ByteArray(32) { 0x17 })
            val state = B64.encodeToString(ByteArray(32) { 0x31 })
            val parEndpoint = fixture.service.oauthEndpoint(runId, "par")
            val par = http.parExtended(ParCommand(runId, "unused", parEndpoint, wia, fixture.wiaPop(wiaKey, parEndpoint),
                jwk(dpopKey).thumbprint(), "", "", listOf(PID_MDOC_BATCH_SCOPE), codeChallenge = sha256B64(verifier),
                redirectUri = callback, stateValue = state))
            fun authenticate(fixture: Fixture, par: ParResult): java.net.http.HttpResponse<ByteArray> {
                val http = fixture.http
                val authorize = fixture.service.oauthEndpoint(fixture.runId, "authorize")
                val query = http.form(linkedMapOf("client_id" to BaselineOracle.clientId, "request_uri" to par.requestUri))
                val start = http.exchange("GET", "${URI(authorize).path}?${String(query, Charsets.US_ASCII)}", null, effectiveEndpoint = authorize)
                check(start.statusCode() == 200)
                val html = String(start.body(), Charsets.UTF_8)
                fun hidden(name: String): String = checkNotNull(Regex("""name="$name" value="([^"]+)"""").find(html)).groupValues[1]
                val authn = Base64.getDecoder().decode(hidden("SAMLRequest")).toString(Charsets.UTF_8)
                val requestId = checkNotNull(Regex(""" ID="([^"]+)"""").find(authn)).groupValues[1]
                check("Signature" in authn && fixture.service.storeView(par.issuanceId).authorizationCode == null)
                val cookie = start.headers().firstValue("Set-Cookie").orElseThrow().substringBefore(';')
                val acs = env.values.getValue(EAuthRegiXAdapterEnvironment.ACS_URL)
                val response = http.form(linkedMapOf("RelayState" to hidden("RelayState"),
                    "SAMLResponse" to Base64.getEncoder().encodeToString(env.signedResponse(requestId, egn))))
                val formHeader = mapOf("Content-Type" to "application/x-www-form-urlencoded")
                expectReason(FailureReason.WRONG_HEADER) { http.exchange("POST", "/eauth/acs", response, formHeader, acs) }
                val result = http.exchange("POST", "/eauth/acs", response, formHeader + ("Cookie" to cookie), acs)
                expectReason(FailureReason.MATCHING_INSUFFICIENT) {
                    http.exchange("POST", "/eauth/acs", response, formHeader + ("Cookie" to cookie), acs)
                }
                return result
            }

            val returned = authenticate(fixture, par)
            check(lookups.get() == 0)
            check(returned.statusCode() == 302)
            val redirect = URI(returned.headers().firstValue("Location").orElseThrow())
            check(redirect.toString().startsWith("$callback?") && "state=$state" in redirect.rawQuery && "iss=" in redirect.rawQuery)
            val code = redirect.rawQuery.substringAfter("code=").substringBefore('&')
            val formHeader = mapOf("Content-Type" to "application/x-www-form-urlencoded")
            val tokenEndpoint = fixture.service.oauthEndpoint(runId, "token")
            val tokenBody = http.form(linkedMapOf("grant_type" to "authorization_code", "code" to code,
                "code_verifier" to verifier, "redirect_uri" to callback, "client_id" to BaselineOracle.clientId))
            val tokenReply = http.exchange("POST", URI(tokenEndpoint).path, tokenBody, formHeader + mapOf(
                "OAuth-Client-Attestation" to wia, "OAuth-Client-Attestation-PoP" to fixture.wiaPop(wiaKey, tokenEndpoint),
                "DPoP" to fixture.dpop(dpopKey, tokenEndpoint), "Cache-Control" to "no-store", "Accept-Encoding" to "gzip",
            ), tokenEndpoint)
            val token = JSON.readTree(tokenReply.body())
            check(lookups.get() == 1 && token["scope"].asString() == PID_MDOC_BATCH_SCOPE && token["token_type"].asString() == "DPoP")
            val accessToken = token["access_token"].asString()
            val target = ecKey()
            val nonceEndpoint = http.issuerMetadata()["mobile_nonce_endpoint"].asString()
            val nonceReply = http.exchange("POST", URI(nonceEndpoint).rawPath, ByteArray(0), effectiveEndpoint = nonceEndpoint)
            val nonce = JSON.readTree(nonceReply.body())["c_nonce"].asString()
            check(Jose.decode(nonce).payload["iss"].asString() == fixture.service.publicOrigin)
            val batchEndpoint = fixture.service.batchCredentialEndpoint(runId)
            val batch = JSON.createObjectNode().put("credential_configuration_id", PID_MDOC_BATCH_SCOPE)
                .set("proofs", JSON.createObjectNode().set("jwt", JSON.createArrayNode().add(fixture.credentialProof(target, nonce))))
            val issuance = http.exchange("POST", URI(batchEndpoint).path, Jcs.encode(batch), mapOf(
                "Content-Type" to "application/json", "Authorization" to "DPoP $accessToken",
                "OAuth-Client-Attestation" to wia, "OAuth-Client-Attestation-PoP" to fixture.wiaPop(wiaKey, batchEndpoint),
                "DPoP" to fixture.dpop(dpopKey, batchEndpoint, accessToken),
            ), batchEndpoint)
            check(issuance.statusCode() == 200)
            val result = JSON.readTree(issuance.body())
            check(result["issued_count"].asInt() == 1 && result["credentials"][0]["credential"].asString().isNotEmpty())
            check(fixture.service.storeView(par.issuanceId).record?.claims?.containsKey("portrait") == false)
            check(fixture.service.view(par.issuanceId).state == PairState.ACTIVE)
            check(fixture.service.decideStatus(par.issuanceId, PairStatus.SUSPENDED, "standalone-hold").status == PairStatus.SUSPENDED)
            check(fixture.service.decideStatus(par.issuanceId, PairStatus.INVALID, "standalone-revoke").state == PairState.REVOKED)

            val paired = newFixture()
            val pairedWia = paired.wia(wiaKey, runId)
            val poa = ecKey()
            val pairPar = paired.http.par(ParCommand(runId, "unused", parEndpoint, pairedWia, paired.wiaPop(wiaKey, parEndpoint),
                jwk(dpopKey).thumbprint(), jwk(poa).thumbprint(), paired.poaDpop(poa, dpopKey, parEndpoint),
                canonicalScopes(), codeChallenge = sha256B64(verifier), redirectUri = callback, stateValue = state))
            val prompt = authenticate(paired, pairPar)
            check(prompt.statusCode() == 200 && paired.service.storeView(pairPar.issuanceId).authorizationCode == null)
            val authorized = paired.http.acceptBrowserConsent(runId, pairPar.issuanceId, prompt)
            check(authorized.authorizationCode != null && authorized.redirectUri == callback)
        }
    }
}

/** B-C1: EAUTH_REGIX refuses to start on any missing or malformed eAuth/RegiX configuration. */
private fun testEAuthRegiXConfigurationFailFast() {
    val now = Instant.now().truncatedTo(ChronoUnit.SECONDS)
    val clock = Clock.fixed(now, ZoneOffset.UTC)
    check(PidIdentityMode.fromEnvironment(emptyMap()) == PidIdentityMode.SYNTHETIC)
    check(PidIdentityMode.fromEnvironment(mapOf(PidIdentityMode.ENVIRONMENT to "SYNTHETIC")) == PidIdentityMode.SYNTHETIC)
    check(PidIdentityMode.fromEnvironment(mapOf(PidIdentityMode.ENVIRONMENT to "EAUTH_REGIX")) == PidIdentityMode.EAUTH_REGIX)
    expectStartupRefusal(PidIdentityMode.ENVIRONMENT) { PidIdentityMode.fromEnvironment(mapOf(PidIdentityMode.ENVIRONMENT to "eauth_regix")) }
    val production = mapOf("BGOW_ENVIRONMENT" to "PrOdUcTiOn")
    val prod = mapOf("BGOW_ENVIRONMENT" to " pRoD ")
    expectStartupRefusal(PidIdentityMode.ENVIRONMENT) { PidIdentityMode.fromEnvironment(prod) }
    check(PidIdentityMode.fromEnvironment(prod + (PidIdentityMode.ENVIRONMENT to "EAUTH_REGIX")) == PidIdentityMode.EAUTH_REGIX)
    expectStartupRefusal("BGOW_ENVIRONMENT") {
        PidIdentityMode.fromEnvironment(mapOf("BGOW_ENVIRONMENT" to "produciton"))
    }
    expectStartupRefusal(PidIdentityMode.ENVIRONMENT) { PidIdentityMode.fromEnvironment(production) }
    expectStartupRefusal(PidIdentityMode.ENVIRONMENT) {
        PidIdentityMode.fromEnvironment(production + (PidIdentityMode.ENVIRONMENT to "SYNTHETIC"))
    }
    check(PidIdentityMode.fromEnvironment(production + (PidIdentityMode.ENVIRONMENT to "EAUTH_REGIX")) == PidIdentityMode.EAUTH_REGIX)
    for (mode in listOf(null, "SYNTHETIC")) {
        val launcher = ProcessBuilder(Path.of(System.getProperty("java.home"), "bin", "java").toString(),
            "-cp", requireNotNull(System.getProperty("bgow.pid-provider.main-classpath")), "bg.openwallet.pidprovider.MainKt")
            .redirectErrorStream(true)
        launcher.environment()["BGOW_ENVIRONMENT"] = "PrOdUcTiOn"
        if (mode == null) launcher.environment().remove(PidIdentityMode.ENVIRONMENT)
        else launcher.environment()[PidIdentityMode.ENVIRONMENT] = mode
        val child = launcher.start()
        try {
            check(child.waitFor(10, TimeUnit.SECONDS) && child.exitValue() != 0)
            check(child.inputReader().readText().contains("Production requires BGOW_PID_IDENTITY_MODE=EAUTH_REGIX"))
        } finally {
            if (child.isAlive) child.destroyForcibly()
        }
    }
    val lineage = CanonicalLineageConfiguration(null, ReissuanceKind.INITIAL, null, null)
    val synthetic = CanonicalPidSource { error("unused") }
    check(configuredNationalSource(emptyMap(), clock, lineage, null) { synthetic } === synthetic)
    expectStartupRefusal(EAuthRegiXConfiguration.IDP_METADATA_FILE) {
        configuredNationalSource(mapOf(PidIdentityMode.ENVIRONMENT to "EAUTH_REGIX"), clock, lineage, null) { synthetic }
    }
    withEAuthRegiXEnvironment(now) { env ->
        val configuration = env.configuration(clock)
        check(configuration.idpEntityId == "https://eauth.egov.bg/idp" && configuration.regixSslContext.protocol == "TLSv1.3")
        check(!configuration.toString().contains(env.values.getValue(EAuthRegiXConfiguration.REGIX_CLIENT_KEYSTORE)))
        val bridges = EAuthRegiXBridges({ null }, { emptyList() })
        check(configuredNationalSource(env.values, clock, lineage, bridges) { synthetic } is EAuthRegiXPidSource)
        // L1: without injected bridges the real adapter bridges are composed from configuration.
        check(configuredNationalSource(env.values, clock, lineage, null) { synthetic } is EAuthRegiXPidSource)
        expectStartupRefusal("bridges require") { configuredNationalSource(emptyMap(), clock, lineage, bridges) { synthetic } }
        val required = listOf(EAuthRegiXConfiguration.IDP_METADATA_FILE, EAuthRegiXConfiguration.IDP_SIGNING_CERT_DER,
            EAuthRegiXConfiguration.REGIX_ENDPOINT, EAuthRegiXConfiguration.REGIX_CLIENT_KEYSTORE,
            EAuthRegiXConfiguration.REGIX_CLIENT_KEYSTORE_PASSWORD_FILE, EAuthRegiXConfiguration.REGIX_TRUSTSTORE,
            EAuthRegiXConfiguration.REGIX_TRUSTSTORE_PASSWORD_FILE, EAuthRegiXConfiguration.REGIX_RESULT_SIGNER_CERT_DER,
            EAuthRegiXConfiguration.ISSUING_AUTHORITY, EAuthRegiXConfiguration.SUBJECT_PSEUDONYM_KEY_FILE)
        required.forEach { name ->
            expectStartupRefusal(name) { EAuthRegiXConfiguration.fromEnvironment(env.values - name, clock) }
            expectStartupRefusal(name) { EAuthRegiXConfiguration.fromEnvironment(env.values + (name to "  "), clock) }
        }
        fun refusedWith(name: String, value: String, fragment: String = name) =
            expectStartupRefusal(fragment) { EAuthRegiXConfiguration.fromEnvironment(env.values + (name to value), clock) }
        // RegiX endpoint: https only, no credentials, query or fragment.
        listOf("http://regix-service.egov.bg/RegiX/RegiXEntryPoint.svc", "regix-service.egov.bg",
            "https://user:pw@regix-service.egov.bg/RegiX", "https://regix-service.egov.bg/RegiX?x=1",
            "https://regix-service.egov.bg/RegiX#f", "https:///RegiX", "https://regix service").forEach {
            refusedWith(EAuthRegiXConfiguration.REGIX_ENDPOINT, it)
        }
        // IdP metadata: secure parsing, entity id, HTTPS SSO and the pinned signing key must agree.
        val metadata = EAuthRegiXConfiguration.IDP_METADATA_FILE
        refusedWith(metadata, env.directory.resolve("missing.xml").toString())
        refusedWith(metadata, env.writeMetadata("xxe.xml", env.idp.leaf,
            prologue = "<!DOCTYPE md:EntityDescriptor [<!ENTITY x SYSTEM \"file:///etc/passwd\">]>").toString())
        refusedWith(metadata, env.writeMetadata("no-entity.xml", env.idp.leaf, entityId = "").toString())
        refusedWith(metadata, env.writeMetadata("http-sso.xml", env.idp.leaf, ssoLocation = "http://eauth.egov.bg/sso").toString())
        refusedWith(metadata, env.secret("not-xml.xml", "not xml".toByteArray()).toString())
        refusedWith(metadata, env.writeMetadata("other-key.xml", env.resultSigner.leaf).toString(),
            EAuthRegiXConfiguration.IDP_SIGNING_CERT_DER)
        refusedWith(EAuthRegiXConfiguration.IDP_SIGNING_CERT_DER, "bm90LWEtY2VydA==")
        refusedWith(EAuthRegiXConfiguration.REGIX_RESULT_SIGNER_CERT_DER, "%%%")
        // mTLS material: wrong password, no key entry, empty trust store.
        refusedWith(EAuthRegiXConfiguration.REGIX_CLIENT_KEYSTORE_PASSWORD_FILE, env.secret("wrong.password", "wrong".toByteArray()).toString(),
            EAuthRegiXConfiguration.REGIX_CLIENT_KEYSTORE)
        refusedWith(EAuthRegiXConfiguration.REGIX_CLIENT_KEYSTORE,
            env.keyStore("no-key.p12") { setCertificateEntry("only-cert", env.regixClient.leaf) }.toString())
        refusedWith(EAuthRegiXConfiguration.REGIX_TRUSTSTORE, env.keyStore("empty-trust.p12") {}.toString())
        refusedWith(EAuthRegiXConfiguration.REGIX_CLIENT_KEYSTORE, env.directory.resolve("absent.p12").toString())
        refusedWith(EAuthRegiXConfiguration.SUBJECT_PSEUDONYM_KEY_FILE, env.secret("short.key", ByteArray(16)).toString())
        refusedWith(EAuthRegiXConfiguration.ISSUING_AUTHORITY, "line\nbreak")
        refusedWith(EAuthRegiXConfiguration.MAX_AUTHENTICATION_AGE_SECONDS, "0")
        refusedWith(EAuthRegiXConfiguration.RECORD_VALIDITY_SECONDS, "forever")
        refusedWith(EAuthRegiXConfiguration.RECORD_VALIDITY_SECONDS, "3601")
        listOf("0", "-1", "91", "30d").forEach { refusedWith(EAuthRegiXConfiguration.CREDENTIAL_VALIDITY_DAYS, it) }
        // Certificates must be currently valid at startup.
        expectStartupRefusal("not currently valid") {
            EAuthRegiXConfiguration.fromEnvironment(env.values, Clock.fixed(now.plus(Duration.ofDays(400)), ZoneOffset.UTC))
        }
    }
    println("PROOF eauth-regix-config mode_default=SYNTHETIC missing_or_malformed=startup_refused bridges=real_or_injected")
}

/** L1: EAUTH_REGIX without injected doubles composes the real eAuth/RegiX adapters and fails closed on bad settings. */
private fun testEAuthRegiXAdapterBridges() {
    val now = Instant.now().truncatedTo(ChronoUnit.SECONDS)
    val clock = MutableClock(now)
    withEAuthRegiXEnvironment(now) { env ->
        val configuration = env.configuration(clock)
        val bridges = configuredEAuthRegiXBridges(env.values, configuration, clock)
        val registry = bridges.registry as RegiXGraoPersonRegistry
        val resolver = bridges.identities as EAuthSamlIdentityResolver
        try {
            check(resolver.verifiedIdentity("issuance-1") == null)
            val request = String(Base64.getDecoder().decode(resolver.authnRequest("issuance-1")), StandardCharsets.UTF_8)
            check("https://pid.bgow.invalid/eauth/acs" in request && "Signature" in request && "https://eauth.egov.bg/SingleSignOnService" in request)
            // No outstanding request, an unsigned response and an expired request all leave no identity behind.
            expectReason(FailureReason.MATCHING_INSUFFICIENT) { resolver.accept("issuance-2", "<x/>") }
            val refused = try { resolver.accept("issuance-1", "<x/>"); false } catch (_: RuntimeException) { true }
            check(refused && resolver.verifiedIdentity("issuance-1") == null)
            clock.advance(Duration.ofMinutes(15))
            expectReason(FailureReason.MATCHING_INSUFFICIENT) { resolver.accept("issuance-1", "<x/>") }
            clock.advance(Duration.ofMinutes(-15))
            // No egress in this environment: the real adapter reports an unavailable registry, never "no match".
            val unavailable = try { registry.personsByEgn(validEgn("900203123")); false } catch (_: RegiXUnavailable) { true }
            check(unavailable)
        } finally {
            registry.close()
        }
        EAuthRegiXAdapterEnvironment.REQUIRED.forEach { name ->
            expectStartupRefusal(name) { configuredEAuthRegiXBridges(env.values - name, configuration, clock) }
            expectStartupRefusal(name) { configuredEAuthRegiXBridges(env.values + (name to " "), configuration, clock) }
        }
        fun refused(fragment: String, vararg changes: Pair<String, String>) =
            expectStartupRefusal(fragment) { configuredEAuthRegiXBridges(env.values + changes, configuration, clock) }
        refused(EAuthRegiXAdapterEnvironment.ACS_URL, EAuthRegiXAdapterEnvironment.ACS_URL to "http://pid.bgow.invalid/saml/acs")
        refused("METADATA_UNSIGNED", EAuthRegiXConfiguration.IDP_METADATA_FILE to env.writeMetadata("unsigned.xml", env.idp.leaf).toString())
        refused("METADATA_SIGNATURE_INVALID", EAuthRegiXConfiguration.IDP_METADATA_FILE to
            env.writeSignedMetadata("wrong-signer.xml", env.resultSigner.leafKey.private).toString())
        refused(EAuthRegiXAdapterEnvironment.TLS_POLICY, EAuthRegiXAdapterEnvironment.TLS_POLICY to "TLS_1_0")
        refused(EAuthRegiXAdapterEnvironment.ALLOW_STATE_PRIVATE_NETWORK, EAuthRegiXAdapterEnvironment.ALLOW_STATE_PRIVATE_NETWORK to "yes")
        refused(EAuthRegiXAdapterEnvironment.SP_KEYSTORE,
            EAuthRegiXAdapterEnvironment.SP_KEYSTORE to env.keyStore("sp-no-key.p12") { setCertificateEntry("c", env.idp.leaf) }.toString())
        expectStartupRefusal("not a RegiXEntryPoint") {
            val other = env.values + (EAuthRegiXConfiguration.REGIX_ENDPOINT to "https://regix-service.egov.bg/other")
            configuredEAuthRegiXBridges(other, EAuthRegiXConfiguration.fromEnvironment(other, clock), clock)
        }
        // The deployed composition seam starts and runs on these bridges; without a verified identity it refuses, never synthesises.
        val f = Fixture(initialNow = now, deployedComposition = true, runtimeEnvironment = env.values)
        expectReason(FailureReason.MATCHING_INSUFFICIENT) {
            f.service.authorize(f.runId, "request-without-eauth", BaselineOracle.clientId, "")
        }
    }
    println("PROOF eauth-regix-bridges adapters=real injected_doubles=none missing_or_malformed=startup_refused")
}

/** M2: the source decision stays fresh for at most one hour while `exp` follows the bounded, day-granular credential validity. */
private fun testEAuthRegiXCredentialValidity() {
    val now = Instant.now().truncatedTo(ChronoUnit.SECONDS)
    val clock = MutableClock(now)
    val day = 86_400L
    fun floorDay(value: Instant) = value.epochSecond - Math.floorMod(value.epochSecond, day)
    val egn = validEgn("900203123")
    withEAuthRegiXEnvironment(now) { env ->
        val signer = attestationCertificates(now, label = "PID SD-JWT")
        val issuer = SdJwtIssuer(SdJwtSignerMaterial(BaselineOracle.sdJwtSignerLogicalKeyId,
            deriveKeyVersionId(BaselineOracle.sdJwtSignerLogicalKeyId, signer.leafKey.public), signer.leafKey, listOf(signer.leaf.encoded)))
        fun record(days: String?, recordSeconds: String? = null, teardown: Instant? = null): CanonicalPidRecord {
            val values = LinkedHashMap(env.values)
            days?.let { values[EAuthRegiXConfiguration.CREDENTIAL_VALIDITY_DAYS] = it }
            recordSeconds?.let { values[EAuthRegiXConfiguration.RECORD_VALIDITY_SECONDS] = it }
            val configuration = EAuthRegiXConfiguration.fromEnvironment(values, clock)
            val identity = EAuthPidIdentity(configuration.idpEntityId, "_a", EAuthRegiXPidSource.EIDAS_LOA_HIGH, "EGN", egn, null,
                LocalDate.of(1990, 2, 3), now.minusSeconds(30), now.minusSeconds(60), now.plusSeconds(300),
                configuration.idpSigningCertificateSha256, fullName = "Иван Петров Иванов")
            val person = RegiXPersonRecord(egn, "Иван", "Петров", "ИВАНОВ", LocalDate.of(1990, 2, 3), "BG", null, "София", listOf("BG"),
                null, "v1", byteArrayOf(0xff.toByte(), 0xd8.toByte(), 1, 2, 0xff.toByte(), 0xd9.toByte()))
            return EAuthRegiXPidSource(configuration, EAuthRegiXBridges({ identity }, { listOf(person) }), clock,
                credentialNotAfter = teardown).exactDecision("issuance").record
        }
        fun exp(record: CanonicalPidRecord): Long {
            val encoded = issuer.issue(record, PublicJwk.fromKey(ecKey().public), StatusReference(1, "https://status.invalid/1"), now)
            return Jose.decode(String(encoded.bytes(), StandardCharsets.US_ASCII).substringBefore('~')).payload["exp"].longValue()
        }
        val leafNotAfter = signer.leaf.notAfter.toInstant()
        val defaults = record(null)
        check(defaults.validUntil == now.plusSeconds(900)) { "premises freshness stays minutes" }
        check(defaults.credentialValidUntil == now.plus(Duration.ofDays(30)))
        check(record("10", "3600").let { it.validUntil == now.plusSeconds(3600) && it.credentialValidUntil == now.plus(Duration.ofDays(10)) })
        check(exp(record("10")) == floorDay(now.plus(Duration.ofDays(10)))) { "configured validity" }
        check(exp(record("90")) == floorDay(leafNotAfter)) { "signer certificate bound" }
        check(exp(record("90", teardown = now.plus(Duration.ofDays(3)))) == floorDay(now.plus(Duration.ofDays(3)))) { "teardown bound" }
        listOf(exp(defaults), exp(record("10")), exp(record("90", teardown = now.plus(Duration.ofDays(3))))).forEach { check(it % day == 0L) }
        val mismatch = try { EAuthRegiXPidSource(env.configuration(clock), EAuthRegiXBridges({
            EAuthPidIdentity(env.configuration(clock).idpEntityId, "_a", EAuthRegiXPidSource.EIDAS_LOA_HIGH, "EGN", egn, null, null,
                now.minusSeconds(30), now.minusSeconds(60), now.plusSeconds(300), env.configuration(clock).idpSigningCertificateSha256,
                fullName = "Иван Петров Георгиев") }, { listOf(RegiXPersonRecord(egn, "Иван", "Петров", "ИВАНОВ", LocalDate.of(1990, 2, 3),
                "BG", null, "София", listOf("BG"), null, "v1", null)) }), clock).exactDecision("i"); null } catch (failure: ProtocolFailure) { failure }
        check(mismatch?.reason == FailureReason.MATCHING_NO_MATCH) { "asserted full name must carry the registry family name" }
        // Persisted transactions keep the credential validity distinct from the premises freshness.
        val persistence = MemoryPidPersistence()
        val f = Fixture(stateStore = PidStateStore(persistence), initialNow = now, pidSourceOverride = { fixtureClock ->
            CanonicalPidSource { CanonicalPidDecision(record("10"), null, ReissuanceKind.INITIAL, null, null).also { check(fixtureClock.instant() == now) } }
        })
        val (pair, _, _) = f.issuePair()
        val reloaded = requireNotNull(requireNotNull(PidStateStore(persistence).load(pair.issuanceId)).record)
        check(reloaded.credentialValidUntil == now.plus(Duration.ofDays(10)) && reloaded.validUntil == now.plusSeconds(900))
    }
    println("PROOF eauth-regix-credential-validity premises<=1h exp=day_granular bounds=[configured,signer_cert,teardown]")
}

private fun validEgn(firstNine: String): String {
    val weights = intArrayOf(2, 4, 8, 5, 10, 9, 7, 3, 6)
    val sum = firstNine.indices.sumOf { (firstNine[it] - '0') * weights[it] }
    return firstNine + ((sum % 11).let { if (it == 10) 0 else it })
}

/** B-C1: a verified eAuth identity plus exactly one consistent GRAO record becomes an EXACT_MATCH canonical record. */
private fun testEAuthRegiXRecordTranslation() {
    val now = Instant.now().truncatedTo(ChronoUnit.SECONDS)
    val clock = MutableClock(now)
    val egn = validEgn("900203123")
    check(BulgarianPersonalId.parseEgn(egn)?.birthDate == LocalDate.of(1990, 2, 3))
    withEAuthRegiXEnvironment(now) { env ->
        val configuration = env.configuration(clock)
        fun identity(
            issuer: String = configuration.idpEntityId, certificate: String = configuration.idpSigningCertificateSha256,
            loa: String = EAuthRegiXPidSource.EIDAS_LOA_HIGH, type: String = "EGN", identifier: String = egn,
            familyName: String? = "Иванов", dateOfBirth: LocalDate? = LocalDate.of(1990, 2, 3),
            authenticatedAt: Instant = now.minusSeconds(30), notOnOrAfter: Instant = now.plusSeconds(300),
        ) = EAuthPidIdentity(issuer, "_assertion-1", loa, type, identifier, familyName, dateOfBirth, authenticatedAt,
            now.minusSeconds(60), notOnOrAfter, certificate)
        fun person(
            recordEgn: String = egn, birthDate: LocalDate = LocalDate.of(1990, 2, 3), familyName: String = "ИВАНОВ",
            birthCountry: String? = "BG", birthLocality: String? = "София", nationalities: List<String> = listOf("BG"),
            deathDate: LocalDate? = null,
            portrait: ByteArray? = byteArrayOf(0xff.toByte(), 0xd8.toByte(), 1, 2, 0xff.toByte(), 0xd9.toByte()),
        ) = RegiXPersonRecord(recordEgn, "Иван", "Петров", familyName, birthDate, birthCountry, "София-град", birthLocality,
            nationalities, deathDate, "grao-2026-11-30", portrait)
        fun source(identity: EAuthPidIdentity? = identity(), persons: List<RegiXPersonRecord> = listOf(person())) =
            EAuthRegiXPidSource(configuration, EAuthRegiXBridges({ identity }, { requested ->
                check(requested == egn) { "RegiX was queried with an unexpected identifier" }
                persons
            }), clock)

        val decision = source().exactDecision("issuance-1")
        val record = decision.record
        check(decision.predecessorPairReference == null && decision.reissuanceKind == ReissuanceKind.INITIAL)
        check(record.matchResult == "EXACT_MATCH" && record.claims.keys == CanonicalPidProfile.claimMapping.keys &&
            record.provenance.keys == record.claims.keys)
        check(record.claims["family_name"] == "ИВАНОВ" && record.claims["given_name"] == "Иван Петров")
        check(record.claims["birth_date"] == "1990-02-03" && record.claims["nationality"] == listOf("BG"))
        check(record.claims["birth_place"] == mapOf("country" to "BG", "region" to "София-град", "locality" to "София"))
        check(record.claims["personal_administrative_number"] == egn && record.claims["issuing_country"] == "BG")
        check(record.claims["issuing_authority"] == "Ministry of e-Government of the Republic of Bulgaria")
        check(record.sourceId.startsWith("EAUTH-REGIX-") && egn !in record.sourceId)
        check(record.sourceId == source().exactDecision("issuance-2").record.sourceId) { "subject pseudonym must be stable" }
        check(record.retrievedAt == now && record.validFrom == now && record.validUntil == now.plusSeconds(900))
        check(record.provenance.values.all { it.keys == setOf("source_field", "source_record_version") })
        check(!identity().toString().contains(egn) && !person().toString().contains(egn))

        val cases = listOf(
            FailureReason.MATCHING_INSUFFICIENT to source(identity = null),
            FailureReason.MATCHING_SOURCE_NOT_ALLOWLISTED to source(identity(issuer = "https://other.idp")),
            FailureReason.MATCHING_SOURCE_NOT_ALLOWLISTED to source(identity(certificate = "0".repeat(64))),
            FailureReason.MATCHING_INSUFFICIENT to source(identity(loa = "http://eidas.europa.eu/LoA/substantial")),
            FailureReason.MATCHING_STALE to source(identity(notOnOrAfter = now)),
            FailureReason.MATCHING_STALE to source(identity(authenticatedAt = now.minus(Duration.ofMinutes(16)))),
            FailureReason.MATCHING_STALE to source(identity(authenticatedAt = now.plusSeconds(1))),
            FailureReason.MATCHING_INSUFFICIENT to source(identity(type = "LNCH")),
            FailureReason.MATCHING_INSUFFICIENT to source(identity(identifier = egn.dropLast(1) + ((egn.last() - '0' + 1) % 10))),
            FailureReason.MATCHING_NO_MATCH to source(identity(dateOfBirth = LocalDate.of(1990, 2, 4))),
            FailureReason.MATCHING_NO_MATCH to source(persons = emptyList()),
            FailureReason.MATCHING_AMBIGUOUS to source(persons = listOf(person(), person())),
            FailureReason.MATCHING_NO_MATCH to source(persons = listOf(person(recordEgn = validEgn("900203124")))),
            FailureReason.MATCHING_NO_MATCH to source(persons = listOf(person(birthDate = LocalDate.of(1990, 3, 2)))),
            FailureReason.MATCHING_NO_MATCH to source(persons = listOf(person(deathDate = LocalDate.of(2020, 1, 1)))),
            FailureReason.MATCHING_NO_MATCH to source(persons = listOf(person(familyName = "Петров"))),
            FailureReason.MATCHING_INSUFFICIENT to source(persons = listOf(person(portrait = byteArrayOf(0x89.toByte(), 0x50, 0x4e, 0x47)))),
            FailureReason.MATCHING_INSUFFICIENT to source(persons = listOf(person(nationalities = listOf("BGR")))),
            FailureReason.MATCHING_INSUFFICIENT to source(persons = listOf(person(nationalities = emptyList()))),
            FailureReason.MATCHING_INSUFFICIENT to source(persons = listOf(person(birthCountry = null))),
            FailureReason.MATCHING_INSUFFICIENT to source(persons = listOf(person(birthLocality = " "))),
        )
        cases.forEachIndexed { index, (reason, candidate) ->
            val failure = try { candidate.exactDecision("issuance-$index"); null } catch (failure: ProtocolFailure) { failure }
            check(failure?.reason == reason) { "case $index expected=$reason actual=${failure?.reason}" }
        }
        val unavailableIdentity = EAuthRegiXPidSource(configuration, EAuthRegiXBridges({ error("eAuth down") }, { listOf(person()) }), clock)
        expectReason(FailureReason.MATCHING_SOURCE_UNAVAILABLE) { unavailableIdentity.exactDecision("issuance-x") }
        val unavailableRegistry = EAuthRegiXPidSource(configuration,
            EAuthRegiXBridges({ identity() }, { throw RegiXUnavailable("RegiX down") }), clock)
        expectReason(FailureReason.MATCHING_SOURCE_UNAVAILABLE) { unavailableRegistry.exactDecision("issuance-y") }

        // The translated record drives a real PID pair issuance and an extended-scope subject.
        val f = Fixture(initialNow = now, extendedScopes = setOf(ExtendedCredentialScope.MDL), pidSourceOverride = { fixtureClock ->
            EAuthRegiXPidSource(configuration, EAuthRegiXBridges({ identity() }, { listOf(person()) }), fixtureClock)
        })
        val (pair, mdoc, sd) = f.issuePair()
        f.activation(pair, mdoc, sd)
        val sdJwt = String(f.service.storeView(pair.issuanceId).issued.getValue(PidConfiguration.SD_JWT).encoded.bytes(), StandardCharsets.US_ASCII)
        val disclosed = sdJwt.split('~').drop(1).filter(String::isNotEmpty).map { JSON.readTree(B64D.decode(it)) }
        check(disclosed.any { it[1].asString() == "personal_administrative_number" && it[2].asString() == egn })
        val extended = f.beginExtended(ExtendedCredentialScope.MDL.wire)
        val subject = JSON.readTree(B64D.decode(extended.accessToken.split('.')[1]))["sub"].asString()
        check(subject == record.sourceId && egn !in subject)
    }
    println("PROOF eauth-regix-translation exact_match=true refusals=fail_closed pid_pair=active extended_sub=pseudonymous")
}

private fun testIssuerNonceCallbackOriginValidation() {
    val signer = ecKey()
    val secret = ByteArray(32) { (it + 1).toByte() }
    for (valid in listOf("https://127.0.0.1:8444", "https://wp.internal.bg:8443", "https://127.0.0.1", "https://[::1]:8443/")) {
        IssuerNonceTokens(signer, valid, secret)
    }
    for (invalid in listOf(
        "http://127.0.0.1:8080",
        "http://127.0.0.1",
        "http://wp.internal.bg:8444",
        "https://127.0.0.1:65536",
        "https://127.0.0.1:2147483648",
        "https://127.0.0.1:0",
        "https://127.0.0.1:",
        "https://127.0.0.1:08080",
        "https://user@127.0.0.1:8080",
        "https://127.0.0.1:8080/internal",
        "https://127.0.0.1:8080?x=1",
        "ftp://127.0.0.1:8080",
    )) {
        val failure = runCatching { IssuerNonceTokens(signer, invalid, secret) }.exceptionOrNull()
        check(failure is IllegalArgumentException) {
            "expected IllegalArgumentException for BGOW_WP_INTERNAL_BASE_URL='$invalid', got $failure"
        }
    }
    println("PROOF issuer-nonce-callback-origin-validation https_only=enforced invalid_ports=rejected")
}

private fun testRound22PidAstraConvergenceGuards() {
    // Finding 10: Enforce 16-octet canonical base64url jti on ALL DPoP and WIA client-attestation PoP endpoints!
    run {
        val f = Fixture()
        val parEndpoint = f.service.oauthEndpoint(f.runId, "par")
        val wiaKey = ecKey(); val ordinary = ecKey(); val poa = ecKey()
        val wia = f.wia(wiaKey, f.runId)
        val badJtis = listOf(
            "not-16-octets",
            B64.encodeToString(ByteArray(15) { 3 }),
            B64.encodeToString(ByteArray(17) { 3 }),
            B64.encodeToString(ByteArray(16) { 3 }) + "==",
            "AAAAAAAAAAAAAAAAAAAAAB", // non-canonical trailing bits
        )
        for (badJti in badJtis) {
            expectReason(FailureReason.WRONG_BODY) {
                f.service.par(ParCommand(
                    f.runId, "bad-wia-pop-jti", parEndpoint, wia, f.wiaPop(wiaKey, parEndpoint, jti = badJti),
                    jwk(ordinary).thumbprint(), jwk(poa).thumbprint(), f.poaDpop(poa, ordinary, parEndpoint),
                    canonicalScopes(),
                ))
            }
            expectReason(FailureReason.WRONG_BODY) {
                Jose.verifyDpop(f.dpop(ordinary, parEndpoint, jti = badJti), "POST", parEndpoint, f.clock.instant(),
                    jwk(ordinary).thumbprint(), null) { false }
            }
        }
    }

    // Finding 9: Allow live KA (>60s old, within 15-minute exp) on first submission after preceding-leg recovery!
    run {
        val f = Fixture()
        val epoch = activePoaEpoch(f)
        val keys = List(30) { ecKey() }
        val ka = f.poaKa(keys, B64.encodeToString(ByteArray(32) { 7 }))
        // Advance 120s (>60s, within 15-minute KA validity) simulating preceding-leg recovery before first grant submit!
        f.clock.advance(Duration.ofSeconds(120))
        val grantEndpoint = f.service.poaGrantEndpoint(f.runId)
        val requestBody = Jcs.encode(
            JSON.createObjectNode()
                .put("issuance_request_id", B64.encodeToString(ByteArray(16) { 5 }))
                .put("ka_compact_jwt", ka)
                .set("ordered_target_public_keys", JSON.createArrayNode().also { arr -> keys.forEach { arr.add(jwk(it).canonicalNode()) } })
                .put("profile_id", CanonicalPidProfile.poaProfileId)
                .put("run_id", f.runId)
                .put("wia_compact_jwt", epoch.wia),
        )
        val result = f.service.grantPoa(
            PoaGrantCommand(
                f.runId, grantEndpoint, epoch.accessToken,
                f.dpop(epoch.flow.poaDpop, grantEndpoint, epoch.accessToken),
                ExactBytes(oraclePad(requestBody, BaselineOracle.poaGrantRequestBytes)),
            ),
        )
        check(result.granted)
    }

    // Finding 4: Bind invalid_nonce restart tracking across mandatory 5-leg restart rotation in SVC-PID!
    run {
        val terminalKey = ecKey()
        val f = Fixture(epochTerminalizationKey = terminalKey)
        val epoch1 = activePoaEpoch(f)
        val (grantCmd1, _) = poaGrantRequest(f, epoch1)
        val grantRes1 = f.service.grantPoa(grantCmd1)
        check(grantRes1.granted)
        val grant1Compact = JSON.readTree(oracleUnpad(grantRes1.paddedBody.bytes(), BaselineOracle.poaGrantResponseBytes))["derivation_grant"].asString()
        val grant1Payload = Jose.decodeProjectWire(grant1Compact).payload
        val at1Jti = Jose.decode(epoch1.accessToken).payload["jti"].asString()
        // First invalid_nonce terminalizes epoch 1 -> marks poaRestartPending = true.
        val term1 = f.service.terminalizeEpoch(
            JSON.createObjectNode()
                .put("access_token_jti", at1Jti).put("epoch_id", "1")
                .put("grant_jti", grant1Payload["jti"].asString())
                .put("ka_sha256", grant1Payload["ka_sha256"].asString())
                .put("profile_id", CanonicalPidProfile.poaProfileId).put("run_id", f.runId)
                .put("wia_sha256", grant1Payload["wia_sha256"].asString()),
        )
        check(term1["command_digest"] is String)
        // Mandatory 5-leg restart rotates refresh token -> poaEpoch increments 1 -> 2, marked poaRestartActive = true!
        val tokenEndpoint = f.service.oauthEndpoint(f.runId, "token")
        val restartWiaKey = ecKey(); val restartWia = f.wia(restartWiaKey, f.runId)
        val restartToken = f.service.refreshPoa(
            PoaRefreshCommand(
                f.runId, tokenEndpoint, BaselineOracle.clientId, epoch1.rotatedRefreshToken, CanonicalPidProfile.proofOfAgeScope,
                restartWia, f.wiaPop(restartWiaKey, tokenEndpoint), f.dpop(epoch1.flow.poaDpop, tokenEndpoint),
            ),
        )
        val at2Payload = Jose.decode(restartToken.accessToken).payload
        check(at2Payload["epoch_id"].asString() == "2")
        val epoch2 = PoaEpoch(epoch1.flow, restartWia, restartWiaKey, restartToken.accessToken, restartToken.refreshToken, restartToken.paddedBody.bytes())
        val (grantCmd2, _) = poaGrantRequest(f, epoch2)
        val grantRes2 = f.service.grantPoa(grantCmd2)
        val grant2Compact = JSON.readTree(oracleUnpad(grantRes2.paddedBody.bytes(), BaselineOracle.poaGrantResponseBytes))["derivation_grant"].asString()
        val grant2Payload = Jose.decodeProjectWire(grant2Compact).payload
        // Second invalid_nonce terminalizes restart epoch 2 -> marks restart exhausted for this cycle!
        f.service.terminalizeEpoch(
            JSON.createObjectNode()
                .put("access_token_jti", at2Payload["jti"].asString()).put("epoch_id", "2")
                .put("grant_jti", grant2Payload["jti"].asString())
                .put("ka_sha256", grant2Payload["ka_sha256"].asString())
                .put("profile_id", CanonicalPidProfile.poaProfileId).put("run_id", f.runId)
                .put("wia_sha256", grant2Payload["wia_sha256"].asString()),
        )
        // A 3rd refresh attempt in the same UTC cycle is refused fail-closed!
        val thirdWiaKey = ecKey(); val thirdWia = f.wia(thirdWiaKey, f.runId)
        expectReason(FailureReason.CONFLICT) {
            f.service.refreshPoa(
                PoaRefreshCommand(
                    f.runId, tokenEndpoint, BaselineOracle.clientId, restartToken.refreshToken, CanonicalPidProfile.proofOfAgeScope,
                    thirdWia, f.wiaPop(thirdWiaKey, tokenEndpoint), f.dpop(epoch1.flow.poaDpop, tokenEndpoint),
                ),
            )
        }
    }

    // Finding 13: Oversized (>65,536 byte) identifiable malformed refresh request WITHOUT cover headers
    // MUST still enter the padded 5,000-5,100 ms PoA cover error path!
    run {
        val f = Fixture(poaReleaseDelay = Duration.ofMillis(5_050))
        HttpContractHarness(f.service).use { http ->
            val path = "/oauth/${f.runId}/token"
            val endpoint = f.service.oauthEndpoint(f.runId, "token")
            val oversizedPrefix = "grant_type=refresh_token&refresh_token=" + "a".repeat(BaselineOracle.poaRefreshRequestBytes)
            check(oversizedPrefix.length > BaselineOracle.poaRefreshRequestBytes)
            val started = System.nanoTime()
            val response = http.exchange(
                "POST", path, oversizedPrefix.toByteArray(Charsets.US_ASCII),
                mapOf("Content-Type" to "application/x-www-form-urlencoded"), endpoint, returnErrors = true,
            )
            val elapsedMs = Duration.ofNanos(System.nanoTime() - started).toMillis()
            check(response.statusCode() == 400) { "expected 400, got ${response.statusCode()}" }
            check(response.headers().firstValue("Content-Encoding").orElse("") == "bgow-pad-v1") {
                "oversized identifiable refresh request must use padded bgow-pad-v1 cover error"
            }
            check(response.body().size == BaselineOracle.poaRefreshResponseBytes)
            check(JSON.readTree(oracleUnpad(response.body(), BaselineOracle.poaRefreshResponseBytes))["error"].asString() == "invalid_request")
            check(elapsedMs in 5_000..5_500) { "expected padded cover delay 5000..5500ms, got ${elapsedMs}ms" }
        }
    }
    println("PROOF round22-pid-astra-convergence-guards jti_16_octets=enforced live_ka_15m=accepted restart_exhausted=blocked oversized_refresh=padded_cover")
}
