package bg.openwallet.attestationprovider

import tools.jackson.databind.JsonNode
import tools.jackson.databind.node.ArrayNode
import tools.jackson.databind.node.ObjectNode
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.security.GeneralSecurityException
import java.security.KeyPair
import java.security.KeyStore
import java.security.PublicKey
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.CertificateException
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneOffset
import java.time.format.DateTimeParseException
import java.util.Base64
import java.util.Date
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.locks.ReentrantLock
import java.util.zip.Deflater
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManagerFactory

/** Default public authority (TLS SNI and HTTP/2 `:authority`) of the attestation provider. */
const val DEFAULT_ATTESTATION_AUTHORITY = "attest.bg-open-wallet.test"

/** Extended (non-PoA) credential kinds served by the attestation provider. */
enum class ExtendedCredentialKind(val pathSegment: String, val statusType: String, val configurationId: String) {
    MDL("mdl-credential", "mdl", MDL_DOC_TYPE),
    EHIC("ehic-credential", "ehic", EHIC_VCT),
    ;

    companion object {
        fun fromStatusType(value: String): ExtendedCredentialKind? = entries.firstOrNull { it.statusType == value }
    }
}

/** Thrown by an [AuthoritativeExtendedRecordProvider] when the authoritative source cannot be consulted. */
class ExtendedRecordSourceUnavailable(message: String, cause: Throwable? = null) : RuntimeException(message, cause)

/** A non-protocol refusal of an extended issuance precondition, rendered as `{"error": <error>}` with [status]. */
internal class ExtendedIssuanceRefusal(val status: Int, val error: String) : RuntimeException(error)

// ---------------------------------------------------------------------------------------------------------------
// Authoritative record providers
// ---------------------------------------------------------------------------------------------------------------

/** The production default: no authoritative source is configured, so every lookup is refused (fail closed). */
internal object UnavailableAuthoritativeExtendedRecordProvider : AuthoritativeExtendedRecordProvider {
    override fun resolveMdlRecord(subject: String, accessTokenJti: String, runId: String): MdlSourceRecord? =
        throw ExtendedRecordSourceUnavailable("no authoritative mDL/EHIC record source is configured")

    override fun resolveEhicRecord(subject: String, accessTokenJti: String, runId: String): EhicSourceRecord? =
        throw ExtendedRecordSourceUnavailable("no authoritative mDL/EHIC record source is configured")
}

enum class ExtendedRecordMode { FIXTURE, FILE, HTTP }

private val SYNTHETIC_PORTRAIT = byteArrayOf(
    0xFF.toByte(), 0xD8.toByte(), 0xFF.toByte(), 0xE0.toByte(), 0x00, 0x10, 0x4A, 0x46, 0x49, 0x46, 0x00, 0x01,
    0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0xFF.toByte(), 0xD9.toByte(),
)

/**
 * Deterministic synthetic records for any authenticated subject. Only admissible outside production: the
 * environment factory refuses this mode when `BGOW_ENVIRONMENT=production`.
 */
class FixtureAuthoritativeExtendedRecordProvider(private val clock: Clock) : AuthoritativeExtendedRecordProvider {
    override fun resolveMdlRecord(subject: String, accessTokenJti: String, runId: String): MdlSourceRecord? {
        if (subject.isBlank()) return null
        val seed = sha256(subject.toByteArray(Charsets.UTF_8))
        val today = LocalDate.ofInstant(clock.instant(), ZoneOffset.UTC)
        return MdlSourceRecord(
            familyName = "SYNTHETIC",
            givenName = "HOLDER",
            birthDate = LocalDate.of(1970, 1, 1).plusDays(seedNumber(seed, 0) % 12_000),
            issueDate = today.minusYears(1),
            expiryDate = today.plusYears(5),
            documentNumber = "SYN" + (seedNumber(seed, 8) % 1_000_000_000L).toString().padStart(9, '0'),
            drivingPrivileges = listOf(DrivingPrivilegeRecord("B", today.minusYears(1), today.plusYears(5))),
            portrait = SYNTHETIC_PORTRAIT,
        )
    }

    override fun resolveEhicRecord(subject: String, accessTokenJti: String, runId: String): EhicSourceRecord? {
        if (subject.isBlank()) return null
        val seed = sha256(subject.toByteArray(Charsets.UTF_8))
        val today = LocalDate.ofInstant(clock.instant(), ZoneOffset.UTC)
        return EhicSourceRecord(
            personalAdministrativeNumber = "SYN-" + (seedNumber(seed, 16) % 10_000_000_000L).toString().padStart(10, '0'),
            documentNumber = "80100" + (seedNumber(seed, 24) % 1_000_000_000_000_000L).toString().padStart(15, '0'),
            dateOfIssuance = today.minusDays(30),
            dateOfExpiry = today.plusYears(1),
        )
    }

    private fun seedNumber(seed: ByteArray, offset: Int): Long =
        ByteBuffer.wrap(seed, offset, 8).long and Long.MAX_VALUE
}

/** Strict JSON codec for authoritative mDL / EHIC records shared by the FILE and HTTP providers. */
internal object ExtendedRecordJson {
    private val mdlFields = setOf(
        "birth_date", "document_number", "driving_privileges", "expiry_date", "family_name", "given_name",
        "issue_date", "issuing_authority", "issuing_country", "portrait", "un_distinguishing_sign",
    )
    private val privilegeRequired = setOf("expiry_date", "issue_date", "vehicle_category_code")
    private val ehicFields = setOf(
        "date_of_expiry", "date_of_issuance", "document_number", "issuing_authority_id", "issuing_authority_name",
        "issuing_country", "personal_administrative_number",
    )

    fun mdl(node: JsonNode?): MdlSourceRecord {
        val obj = node as? ObjectNode ?: throw IllegalArgumentException("mDL record must be a JSON object")
        require(obj.propertyNames().toSet() == mdlFields) { "mDL record must contain exactly $mdlFields" }
        val privileges = obj["driving_privileges"] as? ArrayNode
            ?: throw IllegalArgumentException("driving_privileges must be an array")
        return MdlSourceRecord(
            familyName = text(obj, "family_name"),
            givenName = text(obj, "given_name"),
            birthDate = date(obj, "birth_date"),
            issueDate = date(obj, "issue_date"),
            expiryDate = date(obj, "expiry_date"),
            issuingCountry = text(obj, "issuing_country"),
            issuingAuthority = text(obj, "issuing_authority"),
            documentNumber = text(obj, "document_number"),
            drivingPrivileges = (0 until privileges.size()).map { privilege(privileges[it]) },
            unDistinguishingSign = text(obj, "un_distinguishing_sign"),
            portrait = try { decodeBase64Url(text(obj, "portrait")) } catch (_: ProtocolFailure) {
                throw IllegalArgumentException("portrait must be base64url without padding")
            },
        )
    }

    fun ehic(node: JsonNode?): EhicSourceRecord {
        val obj = node as? ObjectNode ?: throw IllegalArgumentException("EHIC record must be a JSON object")
        require(obj.propertyNames().toSet() == ehicFields) { "EHIC record must contain exactly $ehicFields" }
        return EhicSourceRecord(
            personalAdministrativeNumber = text(obj, "personal_administrative_number"),
            issuingCountry = text(obj, "issuing_country"),
            issuingAuthorityName = text(obj, "issuing_authority_name"),
            issuingAuthorityId = text(obj, "issuing_authority_id"),
            documentNumber = text(obj, "document_number"),
            dateOfIssuance = date(obj, "date_of_issuance"),
            dateOfExpiry = date(obj, "date_of_expiry"),
        )
    }

    fun encodeMdl(record: MdlSourceRecord): ObjectNode = JSON.createObjectNode()
        .put("birth_date", record.birthDate.toString())
        .put("document_number", record.documentNumber)
        .also { node ->
            node.set("driving_privileges", JSON.createArrayNode().also { array ->
                record.drivingPrivileges.forEach { privilege ->
                    val row = JSON.createObjectNode().put("expiry_date", privilege.expiryDate.toString())
                        .put("issue_date", privilege.issueDate.toString())
                        .put("vehicle_category_code", privilege.vehicleCategoryCode)
                    if (privilege.codes.isNotEmpty()) row.set("codes", JSON.createArrayNode().also { codes -> privilege.codes.forEach(codes::add) })
                    array.add(row)
                }
            })
        }
        .put("expiry_date", record.expiryDate.toString())
        .put("family_name", record.familyName)
        .put("given_name", record.givenName)
        .put("issue_date", record.issueDate.toString())
        .put("issuing_authority", record.issuingAuthority)
        .put("issuing_country", record.issuingCountry)
        .put("portrait", B64.encodeToString(record.portrait))
        .put("un_distinguishing_sign", record.unDistinguishingSign)

    fun encodeEhic(record: EhicSourceRecord): ObjectNode = JSON.createObjectNode()
        .put("date_of_expiry", record.dateOfExpiry.toString())
        .put("date_of_issuance", record.dateOfIssuance.toString())
        .put("document_number", record.documentNumber)
        .put("issuing_authority_id", record.issuingAuthorityId)
        .put("issuing_authority_name", record.issuingAuthorityName)
        .put("issuing_country", record.issuingCountry)
        .put("personal_administrative_number", record.personalAdministrativeNumber)

    private fun privilege(node: JsonNode?): DrivingPrivilegeRecord {
        val obj = node as? ObjectNode ?: throw IllegalArgumentException("driving privilege must be a JSON object")
        val names = obj.propertyNames().toSet()
        require(names == privilegeRequired || names == privilegeRequired + "codes") {
            "driving privilege must contain exactly $privilegeRequired and optional codes"
        }
        val codes = obj["codes"]?.let { raw ->
            val array = raw as? ArrayNode ?: throw IllegalArgumentException("codes must be an array of strings")
            (0 until array.size()).map { index ->
                array[index].takeIf { it.isString }?.asString() ?: throw IllegalArgumentException("codes must be strings")
            }
        }.orEmpty()
        return DrivingPrivilegeRecord(text(obj, "vehicle_category_code"), date(obj, "issue_date"), date(obj, "expiry_date"), codes)
    }

    private fun text(node: ObjectNode, name: String): String =
        node[name]?.takeIf { it.isString }?.asString() ?: throw IllegalArgumentException("$name must be a string")

    private fun date(node: ObjectNode, name: String): LocalDate = try {
        LocalDate.parse(text(node, name))
    } catch (_: DateTimeParseException) {
        throw IllegalArgumentException("$name must be an ISO-8601 full-date")
    }
}

private const val MAX_EXTENDED_RECORD_FILE_BYTES = 16 * 1024 * 1024
private const val MAX_EXTENDED_RECORD_RESPONSE_BYTES = 1024 * 1024L

/**
 * Reads authoritative records from a JSON file loaded and fully validated at startup:
 * `{"records":[{"subject":"…","mdl":{…},"ehic":{…}}]}` (`mdl` and `ehic` optional per subject).
 */
class FileAuthoritativeExtendedRecordProvider(path: Path) : AuthoritativeExtendedRecordProvider {
    private val mdl: Map<String, MdlSourceRecord>
    private val ehic: Map<String, EhicSourceRecord>

    init {
        val bytes = try {
            Files.newInputStream(path).use { it.readNBytes(MAX_EXTENDED_RECORD_FILE_BYTES + 1) }
        } catch (failure: IOException) {
            throw IllegalArgumentException("extended record file is unreadable: $path", failure)
        }
        require(bytes.size <= MAX_EXTENDED_RECORD_FILE_BYTES) { "extended record file exceeds $MAX_EXTENDED_RECORD_FILE_BYTES bytes" }
        val root = try { JSON.readTree(bytes) as? ObjectNode } catch (_: Exception) { null }
            ?: throw IllegalArgumentException("extended record file must be a JSON object")
        require(root.propertyNames().toSet() == setOf("records")) { "extended record file must contain exactly {records}" }
        val rows = root["records"] as? ArrayNode ?: throw IllegalArgumentException("records must be an array")
        val mdlRows = linkedMapOf<String, MdlSourceRecord>()
        val ehicRows = linkedMapOf<String, EhicSourceRecord>()
        val subjects = mutableSetOf<String>()
        for (index in 0 until rows.size()) {
            val row = rows[index] as? ObjectNode ?: throw IllegalArgumentException("record $index must be an object")
            val names = row.propertyNames().toSet()
            require("subject" in names && names.all { it in setOf("subject", "mdl", "ehic") } && names.size >= 2) {
                "record $index must contain subject and at least one of mdl/ehic"
            }
            val subject = row["subject"]?.takeIf { it.isString }?.asString()?.takeIf(String::isNotBlank)
                ?: throw IllegalArgumentException("record $index subject must be a non-blank string")
            require(subjects.add(subject)) { "duplicate extended record subject at index $index" }
            row["mdl"]?.let { mdlRows[subject] = ExtendedRecordJson.mdl(it) }
            row["ehic"]?.let { ehicRows[subject] = ExtendedRecordJson.ehic(it) }
        }
        mdl = mdlRows
        ehic = ehicRows
    }

    override fun resolveMdlRecord(subject: String, accessTokenJti: String, runId: String): MdlSourceRecord? = mdl[subject]?.copy()
    override fun resolveEhicRecord(subject: String, accessTokenJti: String, runId: String): EhicSourceRecord? = ehic[subject]
}

/**
 * Fetches authoritative records from an HTTPS registry adapter: `POST <base>/mdl-record` or `<base>/ehic-record`
 * with `{"access_token_jti","run_id","subject"}`. 200 carries one record object, 404 means "no record"; anything
 * else, a timeout, an oversize body or a malformed record is an unavailable source.
 */
class HttpAuthoritativeExtendedRecordProvider(
    private val baseUri: URI,
    private val bearerToken: String?,
    private val client: HttpClient,
    private val requestTimeout: Duration = Duration.ofSeconds(5),
) : AuthoritativeExtendedRecordProvider {
    init {
        require(baseUri.scheme == "https" && hasValidUriAuthority(baseUri) && baseUri.rawQuery == null &&
            baseUri.rawFragment == null) {
            "extended record source must be a plain HTTPS URI without credentials, query, or fragment"
        }
        require(client.followRedirects() == HttpClient.Redirect.NEVER) { "extended record client must not follow redirects" }
        require(!requestTimeout.isNegative && !requestTimeout.isZero && requestTimeout <= Duration.ofSeconds(30))
    }

    override fun resolveMdlRecord(subject: String, accessTokenJti: String, runId: String): MdlSourceRecord? =
        fetch("mdl-record", subject, accessTokenJti, runId)?.let { node ->
            try { ExtendedRecordJson.mdl(node) } catch (failure: IllegalArgumentException) {
                throw ExtendedRecordSourceUnavailable("authoritative mDL record is malformed", failure)
            }
        }

    override fun resolveEhicRecord(subject: String, accessTokenJti: String, runId: String): EhicSourceRecord? =
        fetch("ehic-record", subject, accessTokenJti, runId)?.let { node ->
            try { ExtendedRecordJson.ehic(node) } catch (failure: IllegalArgumentException) {
                throw ExtendedRecordSourceUnavailable("authoritative EHIC record is malformed", failure)
            }
        }

    private fun fetch(suffix: String, subject: String, accessTokenJti: String, runId: String): JsonNode? {
        val body = Jcs.encode(JSON.createObjectNode().put("access_token_jti", accessTokenJti).put("run_id", runId).put("subject", subject))
        val builder = HttpRequest.newBuilder(URI("${baseUri.toString().trimEnd('/')}/$suffix"))
            .timeout(requestTimeout)
            .version(HttpClient.Version.HTTP_1_1)
            .header("Content-Type", "application/json")
            .header("Accept", "application/json")
            .POST(HttpRequest.BodyPublishers.ofByteArray(body))
        if (bearerToken != null) builder.header("Authorization", "Bearer $bearerToken")
        val response = try {
            client.send(builder.build()) {
                HttpResponse.BodySubscribers.limiting(HttpResponse.BodySubscribers.ofByteArray(), MAX_EXTENDED_RECORD_RESPONSE_BYTES)
            }
        } catch (failure: IOException) {
            throw ExtendedRecordSourceUnavailable("authoritative record source is unreachable", failure)
        } catch (failure: InterruptedException) {
            Thread.currentThread().interrupt()
            throw ExtendedRecordSourceUnavailable("authoritative record lookup was interrupted", failure)
        }
        return when (response.statusCode()) {
            404 -> null
            200 -> try {
                JSON.readTree(response.body()) as? ObjectNode
            } catch (_: Exception) {
                null
            } ?: throw ExtendedRecordSourceUnavailable("authoritative record response is not a JSON object")
            else -> throw ExtendedRecordSourceUnavailable("authoritative record source returned HTTP ${response.statusCode()}")
        }
    }
}

internal fun isProductionEnvironment(environment: Map<String, String>): Boolean =
    when (environment["BGOW_ENVIRONMENT"].orEmpty().trim().lowercase()) {
        "production", "prod" -> true
        "", "staging", "development", "dev", "synthetic", "test", "local" -> false
        else -> throw IllegalArgumentException("Unrecognized BGOW_ENVIRONMENT")
    }

/**
 * Selects the authoritative mDL/EHIC record provider from `BGOW_ATTEST_EXTENDED_RECORD_MODE`:
 * - unset: [UnavailableAuthoritativeExtendedRecordProvider] (requests are refused with `record_source_unavailable`);
 * - `FIXTURE`: synthetic records, refused at startup in production;
 * - `FILE`: `BGOW_ATTEST_EXTENDED_RECORD_FILE`;
 * - `HTTP`: `BGOW_ATTEST_EXTENDED_RECORD_URL` (https), optional `BGOW_ATTEST_EXTENDED_RECORD_BEARER_TOKEN` and
 *   `BGOW_ATTEST_EXTENDED_RECORD_ROOT_CERTIFICATE_DER` (base64 DER pinning the source's TLS root).
 */
internal fun extendedRecordProviderFromEnvironment(
    environment: Map<String, String>,
    clock: Clock,
    httpClient: HttpClient? = null,
): AuthoritativeExtendedRecordProvider {
    val production = isProductionEnvironment(environment)
    val rawMode = environment["BGOW_ATTEST_EXTENDED_RECORD_MODE"] ?: return UnavailableAuthoritativeExtendedRecordProvider
    val mode = ExtendedRecordMode.entries.firstOrNull { it.name == rawMode.trim().uppercase() }
        ?: throw IllegalArgumentException("BGOW_ATTEST_EXTENDED_RECORD_MODE must be one of ${ExtendedRecordMode.entries}")
    fun required(name: String): String = environment[name]?.takeIf(String::isNotBlank)
        ?: throw IllegalArgumentException("required extended record environment variable is missing: $name")
    return when (mode) {
        ExtendedRecordMode.FIXTURE -> {
            require(!production) {
                "BGOW_ATTEST_EXTENDED_RECORD_MODE=FIXTURE is refused in the production environment"
            }
            FixtureAuthoritativeExtendedRecordProvider(clock)
        }
        ExtendedRecordMode.FILE -> FileAuthoritativeExtendedRecordProvider(Path.of(required("BGOW_ATTEST_EXTENDED_RECORD_FILE")))
        ExtendedRecordMode.HTTP -> {
            val uri = try { URI(required("BGOW_ATTEST_EXTENDED_RECORD_URL")) } catch (failure: java.net.URISyntaxException) {
                throw IllegalArgumentException("BGOW_ATTEST_EXTENDED_RECORD_URL is not a URI", failure)
            }
            val client = httpClient ?: HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(3))
                .version(HttpClient.Version.HTTP_1_1)
                .followRedirects(HttpClient.Redirect.NEVER)
                .also { builder ->
                    environment["BGOW_ATTEST_EXTENDED_RECORD_ROOT_CERTIFICATE_DER"]?.takeIf(String::isNotBlank)?.let { encoded ->
                        builder.sslContext(pinnedTlsContext(decodeDerCertificate(encoded, "BGOW_ATTEST_EXTENDED_RECORD_ROOT_CERTIFICATE_DER")))
                    }
                }
                .build()
            HttpAuthoritativeExtendedRecordProvider(uri, environment["BGOW_ATTEST_EXTENDED_RECORD_BEARER_TOKEN"]?.takeIf(String::isNotBlank), client)
        }
    }
}

internal fun decodeDerCertificate(encoded: String, name: String): X509Certificate {
    val bytes = try { Base64.getDecoder().decode(encoded.trim()) } catch (failure: IllegalArgumentException) {
        throw IllegalArgumentException("$name must be base64", failure)
    }
    val certificate = try {
        CertificateFactory.getInstance("X.509").generateCertificate(bytes.inputStream()) as X509Certificate
    } catch (failure: CertificateException) {
        throw IllegalArgumentException("$name is not an X.509 certificate", failure)
    }
    require(certificate.encoded.contentEquals(bytes)) { "$name must be exact DER" }
    return certificate
}

private fun pinnedTlsContext(root: X509Certificate): SSLContext {
    val trust = KeyStore.getInstance("PKCS12").apply { load(null, null); setCertificateEntry("root", root) }
    val managers = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(trust) }
    return SSLContext.getInstance("TLSv1.3").apply { init(null, managers.trustManagers, SecureRandom()) }
}

// ---------------------------------------------------------------------------------------------------------------
// Durable status allocation, revocation and status-list publication
// ---------------------------------------------------------------------------------------------------------------

internal data class ExtendedStatusEntry(
    val statusType: String,
    val listId: String,
    val index: Int,
    val validUntil: Instant,
    val revoked: Boolean = false,
    val exactValidUntil: Boolean = true,
)

/** Persistence for allocated extended-credential status entries. */
internal data class ExtendedStatusState(val entries: List<ExtendedStatusEntry>, val sealedThrough: Int? = 0)

internal interface ExtendedStatusPersistence {
    fun load(): ExtendedStatusState
    fun persist(entries: Collection<ExtendedStatusEntry>, sealedThrough: Int)
    fun <T> withLockedState(block: (ExtendedStatusState) -> Pair<ExtendedStatusState?, T>): T
}

internal class InMemoryExtendedStatusPersistence : ExtendedStatusPersistence {
    private var state = ExtendedStatusState(emptyList())
    @Synchronized override fun load(): ExtendedStatusState = state
    @Synchronized override fun persist(entries: Collection<ExtendedStatusEntry>, sealedThrough: Int) {
        state = ExtendedStatusState(entries.toList(), sealedThrough)
    }
    @Synchronized override fun <T> withLockedState(block: (ExtendedStatusState) -> Pair<ExtendedStatusState?, T>): T {
        val (updated, result) = block(state)
        if (updated != null) {
            state = ExtendedStatusState(updated.entries.toList(), checkNotNull(updated.sealedThrough))
        }
        return result
    }
}

/**
 * Atomic JCS file persistence (write temporary + fsync + atomic rename + directory fsync) serialized across threads
 * and OS processes by an advisory lock on a sibling `.lock` file. The file is bound to the run and status base URI
 * so a file from another run can never seed (and collide with) this run's allocations.
 */
internal class FileExtendedStatusStore(
    private val path: Path,
    private val runId: String,
    private val statusBaseUri: String,
) : ExtendedStatusPersistence {
    private val absolutePath: Path = path.toAbsolutePath().normalize()
    private val lockPath: Path = absolutePath.resolveSibling("${absolutePath.fileName}.lock")

    override fun load(): ExtendedStatusState = withLockedState { state -> null to state }

    override fun persist(entries: Collection<ExtendedStatusEntry>, sealedThrough: Int) {
        withLockedState { ExtendedStatusState(entries.toList(), sealedThrough) to Unit }
    }

    override fun <T> withLockedState(block: (ExtendedStatusState) -> Pair<ExtendedStatusState?, T>): T {
        val jvmLock = LOCKS.computeIfAbsent(lockPath) { ReentrantLock() }
        jvmLock.lock()
        try {
            Files.createDirectories(lockPath.parent)
            FileChannel.open(lockPath, StandardOpenOption.CREATE, StandardOpenOption.WRITE).use { lockChannel ->
                lockChannel.lock().use {
                    val current = loadUnlocked()
                    val (updated, result) = block(current)
                    if (updated != null) {
                        persistUnlocked(updated.entries, checkNotNull(updated.sealedThrough))
                    }
                    return result
                }
            }
        } finally {
            jvmLock.unlock()
        }
    }

    private fun loadUnlocked(): ExtendedStatusState {
        if (!Files.exists(absolutePath)) return ExtendedStatusState(emptyList())
        val bytes = Files.readAllBytes(absolutePath)
        val root = try { JSON.readTree(bytes.copyOf()) as? ObjectNode } catch (_: Exception) { null }
            ?: throw IllegalStateException("extended status store is not a JSON object: $path")
        try { Jcs.requireExact(bytes, root) } catch (_: ProtocolFailure) {
            throw IllegalStateException("extended status store is not canonical JCS: $path")
        }
        val version = root["version"]?.asInt()
        val fields = setOf("entries", "run_id", "status_base_uri", "version")
        val expectedFields = if (version == 1) fields else fields + "sealed_through"
        check(version in setOf(1, 2, 3) && root.propertyNames().toSet() == expectedFields) {
            "extended status store has unexpected members: $path"
        }
        check(root["run_id"].asString() == runId && root["status_base_uri"].asString() == statusBaseUri) {
            "extended status store belongs to another run or status origin: $path"
        }
        val rows = root["entries"] as? ArrayNode ?: throw IllegalStateException("extended status entries must be an array")
        val baseEntryFields = setOf("index", "list_id", "revoked", "status_type", "valid_until")
        val entries = (0 until rows.size()).map { index ->
            val row = rows[index] as? ObjectNode ?: throw IllegalStateException("extended status entry $index is not an object")
            val rowFields = row.propertyNames().toSet()
            val exactValidUntil = when (version) {
                1, 2 -> {
                    check(rowFields == baseEntryFields) { "extended status entry $index has unexpected members" }
                    false
                }
                else -> {
                    check(rowFields == baseEntryFields || rowFields == baseEntryFields + "exact_valid_until") {
                        "extended status entry $index has unexpected members"
                    }
                    val flag = row["exact_valid_until"]
                    if (flag == null) {
                        true
                    } else {
                        check(flag.isBoolean && !flag.asBoolean()) {
                            "extended status entry $index has invalid exact_valid_until"
                        }
                        false
                    }
                }
            }
            ExtendedStatusEntry(
                statusType = row["status_type"].asString(),
                listId = row["list_id"].asString(),
                index = row["index"].asInt(),
                validUntil = Instant.ofEpochSecond(row["valid_until"].asLong()),
                revoked = row["revoked"].asBoolean(),
                exactValidUntil = exactValidUntil,
            )
        }
        val sealedThrough = if (version == 1) null else root["sealed_through"].let {
            check(it.isIntegralNumber && it.canConvertToInt() && it.asInt() >= 0) { "invalid sealed list range: $path" }
            it.asInt()
        }
        return ExtendedStatusState(entries, sealedThrough)
    }

    private fun persistUnlocked(entries: Collection<ExtendedStatusEntry>, sealedThrough: Int) {
        val root = JSON.createObjectNode()
        root.set("entries", JSON.createArrayNode().also { rows ->
            entries.sortedWith(compareBy(ExtendedStatusEntry::statusType, ExtendedStatusEntry::listId, ExtendedStatusEntry::index)).forEach { entry ->
                val row = JSON.createObjectNode().put("index", entry.index).put("list_id", entry.listId).put("revoked", entry.revoked)
                    .put("status_type", entry.statusType).put("valid_until", entry.validUntil.epochSecond)
                rows.add(row)
            }
        })
        root.put("run_id", runId).put("status_base_uri", statusBaseUri).put("version", 2).put("sealed_through", sealedThrough)
        val bytes = Jcs.encode(root)
        val parent = Files.createDirectories(absolutePath.parent)
        val temporary = Files.createTempFile(parent, ".extended-status-", ".new")
        try {
            FileChannel.open(temporary, StandardOpenOption.WRITE).use { file ->
                val buffer = ByteBuffer.wrap(bytes)
                while (buffer.hasRemaining()) file.write(buffer)
                file.force(true)
            }
            FileChannel.open(parent, StandardOpenOption.READ).use { directory ->
                Files.move(temporary, absolutePath, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
                directory.force(true)
            }
        } finally {
            Files.deleteIfExists(temporary)
        }
    }

    private companion object {
        val LOCKS = ConcurrentHashMap<Path, ReentrantLock>()
    }
}

/**
 * Allocates random status indices for mDL / EHIC credentials over an initial set of shards per credential type.
 * When those shards fill, allocation rolls over one list at a time. Issued indices stay assigned after expiry,
 * so a delayed revocation always refers to its original credential. Older lists remain available for publication.
 * Status list URIs are `<statusBaseUri>/status/<runId>/extended/<statusType>/<listId>`.
 */
internal class ExtendedCredentialStatusAllocator(
    private val runId: String,
    private val random: SecureRandom = SecureRandom(),
    private val shards: Int = 16,
    private val statusBaseUri: String = DEFAULT_ATTESTATION_ISSUER_ID,
    private val entriesPerList: Int = CanonicalAttestationProfile.statusEntriesPerList,
    private val persistence: ExtendedStatusPersistence = InMemoryExtendedStatusPersistence(),
    private val clock: Clock = Clock.systemUTC(),
) {
    private data class Key(val statusType: String, val generation: Int, val index: Int)

    private val entries = linkedMapOf<Key, ExtendedStatusEntry>()
    private var sealedThrough: Int = 0
    private var version = 0L

    init {
        require(runId.isNotBlank()) { "runId must not be blank" }
        require(shards >= 1) { "shards must be >= 1" }
        require(entriesPerList >= 8 && entriesPerList % 8 == 0) { "entriesPerList must be a positive multiple of 8" }
        requireStatusBaseUri(statusBaseUri)
        val (initialEntries, initialSealedThrough) = persistence.withLockedState { state ->
            null to parseState(state)
        }
        entries.putAll(initialEntries)
        sealedThrough = initialSealedThrough
    }

    private fun parseState(state: ExtendedStatusState): Pair<LinkedHashMap<Key, ExtendedStatusEntry>, Int> {
        // Version 1 pruned expired rows, so any slot in its original list range may have been issued already.
        val resolvedSealedThrough = state.sealedThrough ?: maxOf(
            shards,
            state.entries.mapNotNull { listGeneration(it.listId) }.maxOrNull() ?: 0,
        )
        val parsed = linkedMapOf<Key, ExtendedStatusEntry>()
        state.entries.forEach { entry ->
            val generation = listGeneration(entry.listId)
            check(entry.statusType in STATUS_TYPES && generation != null && entry.index in 0 until entriesPerList) {
                "persisted extended status entry is out of range: $entry"
            }
            val key = Key(entry.statusType, generation, entry.index)
            check(parsed.put(key, entry) == null) { "persisted extended status entry is duplicated: $entry" }
        }
        return parsed to resolvedSealedThrough
    }

    private fun <T> executeLocked(
        action: (current: LinkedHashMap<Key, ExtendedStatusEntry>, currentSealedThrough: Int) -> Pair<Boolean, T>,
    ): T {
        val (finalEntries, finalSealedThrough, result) = persistence.withLockedState { state ->
            val (workingEntries, workingSealedThrough) = parseState(state)
            val (mutated, result) = action(workingEntries, workingSealedThrough)
            val nextState = if (mutated) ExtendedStatusState(workingEntries.values.toList(), workingSealedThrough) else null
            nextState to Triple(workingEntries, workingSealedThrough, result)
        }
        if (finalEntries != entries || finalSealedThrough != sealedThrough) {
            entries.clear()
            entries.putAll(finalEntries)
            sealedThrough = finalSealedThrough
            version++
        }
        return result
    }

    fun listUri(statusType: String, listId: String): String = "$statusBaseUri/status/$runId/extended/$statusType/$listId"

    private fun listGeneration(listId: String): Int? =
        LIST_ID.matchEntire(listId)?.groupValues?.get(1)?.toIntOrNull()

    @Synchronized
    fun isKnownList(statusType: String, listId: String): Boolean = executeLocked { current, currentSealed ->
        false to (listGeneration(listId)?.let { generation ->
            generation <= maxOf(shards, currentSealed) || current.keys.any { it.statusType == statusType && it.generation == generation }
        } == true)
    }

    @Synchronized
    fun allocate(statusType: String, validUntil: Instant): StatusReference {
        require(statusType in STATUS_TYPES) { "invalid status type: $statusType" }
        val normalizedValidUntil = Instant.ofEpochSecond(validUntil.epochSecond)
        return executeLocked { current, currentSealed ->
            val active = allocationRange(statusType, current, currentSealed)
            val key = pickFree(statusType, active, current)
            val entry = ExtendedStatusEntry(statusType, "list-${key.generation}", key.index, normalizedValidUntil)
            current[key] = entry
            true to StatusReference(ordinal = 0, uri = listUri(statusType, entry.listId), index = key.index, validUntil = normalizedValidUntil)
        }
    }

    /** Returns an allocation that was never handed out (its request failed to commit); unknown references are ignored. */
    @Synchronized
    fun release(reference: StatusReference) {
        val key = referenceKey(reference.uri, reference.index) ?: return
        executeLocked { current, _ ->
            val existing = current[key]
            if (existing == null || existing.validUntil != reference.validUntil) {
                false to Unit
            } else {
                current.remove(key)
                true to Unit
            }
        }
    }

    /** Revokes by the status reference (`uri`, `idx`, `expectedValidUntil`) embedded in an issued credential. */
    @Synchronized
    fun revoke(uri: String, index: Int, expectedValidUntil: Instant): Boolean {
        val key = referenceKey(uri, index) ?: return false
        return executeLocked { current, currentSealed ->
            val existing = current[key] ?: return@executeLocked false to false
            if (!matchesRevocationExpiry(key, existing, expectedValidUntil, currentSealed)) {
                return@executeLocked false to false
            }
            if (existing.revoked) return@executeLocked false to true
            current[key] = existing.copy(revoked = true)
            true to true
        }
    }

    private fun matchesRevocationExpiry(
        key: Key,
        existing: ExtendedStatusEntry,
        expectedValidUntil: Instant,
        currentSealed: Int,
    ): Boolean {
        if (expectedValidUntil == existing.validUntil) return true
        if (expectedValidUntil.isAfter(existing.validUntil)) return false
        // Non-recycled lists (generation > currentSealed) uniquely assign each (listUri, index) to at most one
        // credential ever issued, so any expectedValidUntil <= existing.validUntil cannot refer to another credential.
        if (key.generation > currentSealed) return true
        // Legacy v1 lists (generation <= currentSealed) only recycled slots after the previous entry's
        // persisted deadline had passed (oldSignedExpiry <= oldValidUntil <= reuseTime <= now). A still-live
        // credential cannot have been recycled, whereas an already-expired one with an earlier expiry fails closed.
        return clock.instant().isBefore(expectedValidUntil)
    }

    /** Revokes by the exact [StatusReference] embedded in an issued credential. */
    fun revoke(reference: StatusReference): Boolean = revoke(reference.uri, reference.index, reference.validUntil)

    private fun referenceKey(uri: String, index: Int): Key? {
        val prefix = "$statusBaseUri/status/$runId/extended/"
        if (!uri.startsWith(prefix)) return null
        val parts = uri.removePrefix(prefix).split('/')
        if (parts.size != 2 || parts[0] !in STATUS_TYPES) return null
        val generation = listGeneration(parts[1]) ?: return null
        return Key(parts[0], generation, index)
    }

    @Synchronized
    fun entry(statusType: String, listId: String, index: Int): ExtendedStatusEntry? = executeLocked { current, _ ->
        false to listGeneration(listId)?.let { current[Key(statusType, it, index)] }
    }

    @Synchronized
    fun allocatedCount(): Int = executeLocked { current, _ ->
        false to current.size
    }

    /** The one-bit packed list (LSB-first within each byte) and the mutation version it reflects. */
    @Synchronized
    fun packed(statusType: String, listId: String): Pair<ByteArray, Long> {
        val packedBytes = executeLocked { current, _ ->
            val packed = ByteArray(entriesPerList / 8)
            current.values.filter { it.statusType == statusType && it.listId == listId && it.revoked }.forEach { entry ->
                packed[entry.index / 8] = (packed[entry.index / 8].toInt() or (1 shl (entry.index % 8))).toByte()
            }
            false to packed
        }
        return packedBytes to version
    }

    private fun allocationRange(statusType: String, current: Map<Key, ExtendedStatusEntry>, currentSealed: Int): IntRange {
        val keys = current.keys.filter { it.statusType == statusType }
        val latest = keys.maxOfOrNull(Key::generation) ?: 0
        val initialEnd = maxOf(currentSealed, shards)
        if (currentSealed == 0 && latest <= shards && keys.size.toLong() < shards.toLong() * entriesPerList) {
            return 1..shards
        }
        if (latest > initialEnd && keys.count { it.generation == latest } < entriesPerList) return latest..latest
        val previous = maxOf(initialEnd, latest)
        if (previous == Int.MAX_VALUE) throw ProtocolFailure(FailureReason.CONFLICT)
        val next = previous + 1
        return next..next
    }

    private fun pickFree(statusType: String, active: IntRange, current: Map<Key, ExtendedStatusEntry>): Key {
        repeat(256) {
            val candidate = Key(statusType, active.first + random.nextInt(active.last - active.first + 1), random.nextInt(entriesPerList))
            if (candidate !in current) return candidate
        }
        // Dense lists: deterministic scan from a random starting point guarantees a free slot is found if one exists.
        val total = (active.last.toLong() - active.first + 1) * entriesPerList
        val start = (random.nextLong() and Long.MAX_VALUE) % total
        var position = start
        do {
            val candidate = Key(statusType, active.first + (position / entriesPerList).toInt(), (position % entriesPerList).toInt())
            if (candidate !in current) return candidate
            position = (position + 1) % total
        } while (position != start)
        error("No free slot in the active extended status list range")
    }

    companion object {
        val STATUS_TYPES: Set<String> = ExtendedCredentialKind.entries.map(ExtendedCredentialKind::statusType).toSet()
        private val LIST_ID = Regex("^list-([1-9][0-9]{0,9})$")
    }
}

internal fun requireStatusBaseUri(value: String): String {
    val uri = try { URI(value) } catch (failure: java.net.URISyntaxException) {
        throw IllegalArgumentException("statusBaseUri is not a URI", failure)
    }
    require(uri.scheme == "https" && hasValidUriAuthority(uri) && uri.rawQuery == null &&
        uri.rawFragment == null && uri.rawPath.isNullOrEmpty() && !value.endsWith("/")) {
        "statusBaseUri must be an HTTPS origin with a valid port and without path, credentials, query or fragment"
    }
    return value
}

internal fun ecP256KeyPairMatches(keyPair: KeyPair, expectedPublicKey: PublicKey = keyPair.public): Boolean = try {
    val probe = "BGOW_EXTENDED_SIGNER_BINDING_V1".toByteArray(Charsets.US_ASCII)
    val signature = Signature.getInstance("SHA256withECDSAinP1363Format").run {
        initSign(keyPair.private)
        update(probe)
        sign()
    }
    Signature.getInstance("SHA256withECDSAinP1363Format").run {
        initVerify(expectedPublicKey)
        update(probe)
        verify(signature)
    }
} catch (_: GeneralSecurityException) {
    false
}

/** Dedicated signer for extended-credential status list tokens (`statuslist+jwt`). */
class ExtendedStatusSigner(val keyPair: KeyPair, certificateChainDer: List<ByteArray>) {
    private val chain = certificateChainDer.map(ByteArray::copyOf)

    init {
        require(chain.isNotEmpty()) { "status signer certificate chain must not be empty" }
        requireP256PublicKey(keyPair.public, FailureReason.SIGNER_UNAVAILABLE)
        val leafCert = leaf()
        require(leafCert.basicConstraints == -1) { "status signer certificate must be an end-entity (non-CA) certificate" }
        val keyUsage = leafCert.keyUsage
        require(keyUsage != null && keyUsage.getOrNull(0) == true && keyUsage.getOrNull(5) != true) {
            "status signer certificate must assert digitalSignature KeyUsage and must not assert keyCertSign"
        }
        val leafPublicKey = leafCert.publicKey
        require(leafPublicKey.encoded.contentEquals(keyPair.public.encoded)) { "status signer key does not match its certificate" }
        require(ecP256KeyPairMatches(keyPair, leafPublicKey)) { "status signer private key does not match its certificate" }
    }

    fun certificateChainDer(): List<ByteArray> = chain.map(ByteArray::copyOf)
    fun leaf(): X509Certificate = CertificateFactory.getInstance("X.509").generateCertificate(chain.first().inputStream()) as X509Certificate
}

/** Logical key identifier prefix used in the `kid` of extended status list tokens. */
const val EXTENDED_STATUS_LOGICAL_KEY_PREFIX = "SVC-ATTEST-EXTENDED-STATUS"
private const val EXTENDED_STATUS_TOKEN_LIFETIME_SECONDS = 86_400L
private const val EXTENDED_STATUS_CACHE_SECONDS = 60L

/**
 * Publishes signed IETF Token Status List tokens for the extended status lists:
 * header `{alg: ES256, kid, typ: statuslist+jwt, x5c}`, payload
 * `{exp, iat, iss, profile_id, run_id, status_list: {bits: 1, lst}, sub: <list URI>, ttl}`. `lst` is the
 * base64url (no padding) zlib (RFC 1950) compression of the LSB-first one-bit array; bit value 1 means INVALID.
 * The token is signed by the dedicated status signer when configured, otherwise by the credential type's document
 * signer (whose certificate is then the `x5c` leaf).
 */
internal data class PublishedExtendedStatusList(val compact: String, val ttlSeconds: Long)

internal class ExtendedStatusListPublisher(
    private val runId: String,
    private val issuerIdentifier: String,
    private val allocator: ExtendedCredentialStatusAllocator,
    private val clock: Clock,
    private val teardown: Instant,
    private val statusSigner: ExtendedStatusSigner?,
    private val documentSigners: Map<ExtendedCredentialKind, ExtendedDocumentSignerMaterial>,
) {
    private data class Cached(
        val version: Long,
        val issuedAt: Instant,
        val expiresAt: Instant,
        val ttlSeconds: Long,
        val compact: String,
    )
    private val cache = mutableMapOf<Pair<ExtendedCredentialKind, String>, Cached>()

    private fun signer(kind: ExtendedCredentialKind, now: Instant): Triple<KeyPair, List<ByteArray>, Instant> {
        if (statusSigner != null) {
            val leaf = statusSigner.leaf()
            try {
                leaf.checkValidity(Date.from(now))
            } catch (_: CertificateException) {
                throw ProtocolFailure(FailureReason.SIGNER_UNAVAILABLE)
            }
            val notAfter = leaf.notAfter.toInstant()
            if (!now.isBefore(notAfter) || notAfter.epochSecond <= now.epochSecond) {
                throw ProtocolFailure(FailureReason.SIGNER_UNAVAILABLE)
            }
            return Triple(statusSigner.keyPair, statusSigner.certificateChainDer(), notAfter)
        }
        val material = documentSigners[kind] ?: throw ProtocolFailure(FailureReason.SIGNER_UNAVAILABLE)
        val leaf = material.validateAt(now)
        val notAfter = minOf(leaf.notAfter.toInstant(), material.iaca().notAfter.toInstant())
        if (!now.isBefore(notAfter) || notAfter.epochSecond <= now.epochSecond) {
            throw ProtocolFailure(FailureReason.SIGNER_UNAVAILABLE)
        }
        return Triple(material.keyPair, listOf(leaf.encoded), notAfter)
    }

    /** Throws [ProtocolFailure] (SIGNER_UNAVAILABLE / EXPIRED) when this kind's list cannot currently be published. */
    fun requireAvailable(kind: ExtendedCredentialKind, now: Instant) {
        if (!now.isBefore(teardown) || teardown.epochSecond <= now.epochSecond) throw ProtocolFailure(FailureReason.EXPIRED)
        signer(kind, now)
    }

    @Synchronized
    fun publish(kind: ExtendedCredentialKind, listId: String): String = publishWithTtl(kind, listId).compact

    @Synchronized
    fun publishWithTtl(kind: ExtendedCredentialKind, listId: String): PublishedExtendedStatusList {
        require(allocator.isKnownList(kind.statusType, listId)) { "unknown extended status list: $listId" }
        val now = clock.instant()
        if (!now.isBefore(teardown) || teardown.epochSecond <= now.epochSecond) throw ProtocolFailure(FailureReason.EXPIRED)
        val (keyPair, chain, signerNotAfter) = signer(kind, now)
        val (packed, version) = allocator.packed(kind.statusType, listId)
        cache[kind to listId]?.let { cached ->
            if (cached.version == version && now.isBefore(cached.expiresAt) && !now.isBefore(cached.issuedAt) &&
                now.isBefore(cached.issuedAt.plusSeconds(EXTENDED_STATUS_CACHE_SECONDS)) &&
                now.isBefore(signerNotAfter) && !cached.expiresAt.isAfter(signerNotAfter)
            ) {
                val remaining = java.time.Duration.between(
                    now,
                    minOf(cached.expiresAt, cached.issuedAt.plusSeconds(EXTENDED_STATUS_CACHE_SECONDS), signerNotAfter, teardown),
                ).seconds.coerceAtLeast(0L)
                return PublishedExtendedStatusList(cached.compact, minOf(EXTENDED_STATUS_CACHE_SECONDS, cached.ttlSeconds, remaining))
            }
        }
        val issuedAt = Instant.ofEpochSecond(now.epochSecond)
        val teardownBound = Instant.ofEpochSecond(minOf(issuedAt.plusSeconds(EXTENDED_STATUS_TOKEN_LIFETIME_SECONDS), teardown).epochSecond)
        if (!teardownBound.isAfter(issuedAt)) throw ProtocolFailure(FailureReason.EXPIRED)
        val certBound = Instant.ofEpochSecond(signerNotAfter.epochSecond)
        if (!certBound.isAfter(issuedAt)) throw ProtocolFailure(FailureReason.SIGNER_UNAVAILABLE)
        val expiresAt = minOf(teardownBound, certBound)
        val jwtTtl = minOf(CanonicalAttestationProfile.statusTtlSeconds, expiresAt.epochSecond - issuedAt.epochSecond)
        val header = JSON.createObjectNode().put("alg", "ES256")
            .put("kid", deriveKeyVersionId("$EXTENDED_STATUS_LOGICAL_KEY_PREFIX-${kind.name}", keyPair.public))
            .put("typ", "statuslist+jwt")
        header.set("x5c", JSON.createArrayNode().also { array -> chain.forEach { array.add(Base64.getEncoder().encodeToString(it)) } })
        val payload = JSON.createObjectNode()
            .put("exp", expiresAt.epochSecond)
            .put("iat", issuedAt.epochSecond)
            .put("iss", issuerIdentifier)
            .put("profile_id", CanonicalAttestationProfile.rootProfileId)
            .put("run_id", runId)
        payload.set("status_list", JSON.createObjectNode().put("bits", 1).put("lst", zlibBase64Url(packed)))
        payload.put("sub", allocator.listUri(kind.statusType, listId))
            .put("ttl", jwtTtl)
        val compact = Jose.sign(header, payload, keyPair)
        cache[kind to listId] = Cached(version, issuedAt, expiresAt, jwtTtl, compact)
        val remaining = java.time.Duration.between(
            now,
            minOf(expiresAt, issuedAt.plusSeconds(EXTENDED_STATUS_CACHE_SECONDS), signerNotAfter, teardown),
        ).seconds.coerceAtLeast(0L)
        return PublishedExtendedStatusList(compact, minOf(EXTENDED_STATUS_CACHE_SECONDS, jwtTtl, remaining))
    }
}

internal fun zlibBase64Url(uncompressed: ByteArray): String {
    val deflater = Deflater(Deflater.BEST_COMPRESSION)
    try {
        deflater.setInput(uncompressed.copyOf())
        deflater.finish()
        val output = ByteArrayOutputStream()
        val buffer = ByteArray(4096)
        while (!deflater.finished()) {
            val count = deflater.deflate(buffer)
            output.write(buffer, 0, count)
        }
        return B64.encodeToString(output.toByteArray())
    } finally {
        deflater.end()
    }
}
