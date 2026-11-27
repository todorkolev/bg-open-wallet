package bg.openwallet.androidwallet

import java.io.InputStream
import java.net.URI
import java.security.GeneralSecurityException
import java.security.interfaces.ECPublicKey
import java.time.Clock
import java.time.Instant

const val TS10_MIGRATION_PROFILE = "synthetic-ts10-migration-v1"

// The release pins this exact local schema and the owner lock also binds the encrypted object.
private const val MIGRATION_SCHEMA =
    "synthetic-ts10-migration-v1\nTS10 1.2:3.18,3.19.1,3.19.13,4.2,5\nDEC-027\n" +
        "credential-info-v1\njwt_vc_json:synthetic-membership-v1\nempty-transaction-log"
val ts10MigrationSchemaDigest: String = digest(MIGRATION_SCHEMA.toByteArray())

enum class MigrationReason {
    UNSUPPORTED_PROFILE, CANCELLED, MALFORMED, CONFLICT, AUTHENTICATION_FAILED, OWNER_LOCK_MISMATCH,
    UNAUTHORIZED_ISSUER, INVALID_SCHEMA, INVALID_SIGNATURE, EXPIRED_CREDENTIAL, STATUS_INVALID,
    ISSUER_UNAVAILABLE, STATUS_UNAVAILABLE, REISSUANCE_REQUIRED, STORAGE_FAILURE, REISSUANCE_FAILED, PARTIAL_IMPORT,
}

class MigrationFailure(val reason: MigrationReason) : IllegalStateException(reason.name)

enum class MigrationDisposition { PENDING, SUCCESS, FAILURE }
enum class MigrationChoice { METADATA_AND_REISSUE, FULL_TRANSFER }
enum class MigrationCredentialStatus { VALID, INVALID, UNAVAILABLE }

data class MigrationIssuerIdentifier(val type: String, val identifier: String)

data class MigrationCredentialInfo(
    val credentialIdentifier: String,
    val format: String,
    val issuerIdentifier: List<MigrationIssuerIdentifier>,
    val issuerType: String,
    val issuerName: String,
    val supplyPointURL: String,
) {
    init {
        require(credentialIdentifier.validMigrationText(512) && format in ts10Formats)
        require(issuerType in setOf("QEAAProvider", "NonQEAAProvider", "PubEEAProvider", "PIDProvider"))
        require(issuerName.validMigrationText(256))
        require(issuerIdentifier.size in 1..8 && issuerIdentifier.distinct().size == issuerIdentifier.size)
        require(issuerIdentifier.all { it.type.validMigrationText(256) && it.identifier.validMigrationText(256) })
        require(supplyPointURL.validMigrationText(512) && isHttps(supplyPointURL))
    }
}

class MigrationExportItem(
    info: MigrationCredentialInfo,
    val deviceBound: Boolean,
    val choice: MigrationChoice = MigrationChoice.METADATA_AND_REISSUE,
    credential: ByteArray? = null,
) {
    val info = info.copy(issuerIdentifier = java.util.Collections.unmodifiableList(info.issuerIdentifier.toList()))
    // Caller owns source inventory bytes. The migration operation only borrows a copy.
    private val source = credential
    internal fun copyCredential(): ByteArray = requireNotNull(source).copyOf()
}

data class MigrationExportSelection(val info: MigrationCredentialInfo, val choice: MigrationChoice)

/** Requests explicit, fresh OS-backed user authorization for the displayed selection. */
fun interface MigrationExportAuthorizer {
    fun authorize(selection: List<MigrationExportSelection>): Boolean
}

data class MigrationOwnerLock(val profileId: String, val schemaSha256: String, val objectSha256: String)

class MigrationExport internal constructor(private val compact: ByteArray, val ownerLock: MigrationOwnerLock) {
    fun encryptedBytes(): ByteArray = compact.copyOf()
}

data class MigrationImportedItem(
    val position: Int,
    val credentialType: String?,
    val disposition: MigrationDisposition,
    val reason: MigrationReason? = null,
)

data class MigrationImportResult(val items: List<MigrationImportedItem>) {
    val disposition: MigrationDisposition get() = when {
        items.all { it.disposition == MigrationDisposition.SUCCESS } -> MigrationDisposition.SUCCESS
        items.all { it.disposition == MigrationDisposition.FAILURE } -> MigrationDisposition.FAILURE
        else -> MigrationDisposition.PENDING
    }
}

sealed interface MigrationIssuerTrust {
    data class Authorized(val publicKey: ECPublicKey, val info: MigrationCredentialInfo) : MigrationIssuerTrust
    data object Unavailable : MigrationIssuerTrust
    data object Unauthorized : MigrationIssuerTrust
}

/** The destination wallet supplies its independently refreshed trust and status view. */
interface MigrationTrustView {
    fun issuer(issuer: String, keyId: String): MigrationIssuerTrust
    fun status(issuer: String, credentialId: String, now: Instant): MigrationCredentialStatus
}

/**
 * Destination-local storage boundary. Each call atomically records the item and any material.
 * The implementation copies material it retains. Pending full-transfer entries retain only the
 * disposition and can be revalidated by resubmitting the encrypted object.
 */
interface MigrationDestination {
    fun record(
        migrationDigest: String,
        item: MigrationImportedItem,
        reissuance: MigrationCredentialInfo? = null,
        verifiedCredential: ByteArray? = null,
    ): MigrationImportedItem
}

/** In-memory core inventory. A device persistence adapter can implement the same atomic boundary. */
class LocalMigrationInventory : MigrationDestination {
    private data class Entry(
        val result: MigrationImportedItem,
        val reissuance: MigrationCredentialInfo?,
        val credential: ByteArray?,
    )

    private val entries = linkedMapOf<Pair<String, Int>, Entry>()

    @Synchronized
    override fun record(
        migrationDigest: String,
        item: MigrationImportedItem,
        reissuance: MigrationCredentialInfo?,
        verifiedCredential: ByteArray?,
    ): MigrationImportedItem {
        require(isDigest(migrationDigest) && item.position >= 0)
        require((verifiedCredential != null) == (item.disposition == MigrationDisposition.SUCCESS))
        require(reissuance == null || item.reason == MigrationReason.REISSUANCE_REQUIRED)
        val key = migrationDigest to item.position
        val prior = entries[key]
        if (prior?.result?.disposition == MigrationDisposition.SUCCESS) return prior.result
        val pending = reissuance?.copy(issuerIdentifier = java.util.Collections.unmodifiableList(reissuance.issuerIdentifier.toList()))
        entries[key] = Entry(item, pending, verifiedCredential?.copyOf())
        return item
    }

    @Synchronized
    fun items(migrationDigest: String): List<MigrationImportedItem> =
        entries.filterKeys { it.first == migrationDigest }.values.map { it.result }.sortedBy { it.position }

    @Synchronized
    fun reissuance(migrationDigest: String, position: Int): MigrationCredentialInfo? =
        entries[migrationDigest to position]?.reissuance

    @Synchronized
    fun credential(migrationDigest: String, position: Int): ByteArray? =
        entries[migrationDigest to position]?.credential?.copyOf()
}

class Ts10Migration(
    private val catalogue: CatalogueAdmission,
    private val trust: MigrationTrustView,
    private val destination: MigrationDestination,
    private val history: LocalHistoryStore,
    private val clock: Clock,
    private val random: RandomOctets = OsCsprng,
) {
    /** Consumes the caller's password buffer on every exit, including cancellation. */
    fun export(
        transactionId: String,
        items: List<MigrationExportItem>,
        passwordUtf8: ByteArray,
        authorizer: MigrationExportAuthorizer,
    ): MigrationExport = withHistory(transactionId, MigrationHistoryAction.EXPORT, passwordUtf8) {
        val selection = items.toList()
        require(selection.size <= MAX_ITEMS)
        if (selection.map { it.info.identity() }.toSet().size != selection.size) failMigration(MigrationReason.CONFLICT)
        require(selection.none { it.deviceBound && it.choice == MigrationChoice.FULL_TRANSFER })
        if (!authorizer.authorize(selection.map { MigrationExportSelection(it.info, it.choice) })) {
            failMigration(MigrationReason.CANCELLED)
        }

        val metadata = selection.filter { it.choice == MigrationChoice.METADATA_AND_REISSUE }
        val full = selection.filter { it.choice == MigrationChoice.FULL_TRANSFER }
        val plaintext = MigrationPlaintext()
        try {
            plaintext.append("{\"listOfCredentials\":")
            plaintext.append(CanonicalJson.encode(JsonArray(metadata.map { it.info.toJson() })))
            plaintext.append(",\"nonDeviceBoundCredentials\":[")
            full.forEachIndexed { index, item ->
                val credential = item.copyCredential()
                try {
                    val validated = validateFull(item.info.format, credential)
                    if (validated.reason != null) failMigration(validated.reason)
                    if (validated.info?.identity() != item.info.identity()) failMigration(MigrationReason.CONFLICT)
                    if (index != 0) plaintext.append(",")
                    plaintext.append("{\"credential\":\"")
                    plaintext.append(credential)
                    plaintext.append("\",\"format\":")
                    plaintext.append(CanonicalJson.encode(JsonString(item.info.format)))
                    plaintext.append("}")
                } finally {
                    credential.fill(0)
                }
            }
            plaintext.append("],\"transactionLog\":[]}")
            val payload = plaintext.copyBytes()
            try {
                val encrypted = Ts10CompactJwe.encrypt(payload, passwordUtf8, random)
                MigrationExport(encrypted, MigrationOwnerLock(TS10_MIGRATION_PROFILE, ts10MigrationSchemaDigest, digest(encrypted)))
            } finally {
                payload.fill(0)
            }
        } finally {
            plaintext.clear()
        }
    }

    /** Validates every full entry and checks conflicts before any item is recorded. */
    fun import(
        transactionId: String,
        input: InputStream,
        lock: MigrationOwnerLock,
        passwordUtf8: ByteArray,
        cancelled: () -> Boolean = { false },
    ): MigrationImportResult = withHistory(transactionId, MigrationHistoryAction.IMPORT, passwordUtf8) {
        requireLock(lock)
        if (cancelled()) failMigration(MigrationReason.CANCELLED)
        val compact = Encoding.readBounded(input, MAX_BYTES, "TS10 migration object")
        val objectDigest = digest(compact)
        if (lock.objectSha256 != objectDigest) failMigration(MigrationReason.OWNER_LOCK_MISMATCH)
        val plaintext = Ts10CompactJwe.decrypt(compact, passwordUtf8)
        try {
            CanonicalJson.withParsedCredentials(plaintext) { parseAndRecord(it, objectDigest, cancelled) }
        } finally {
            plaintext.fill(0)
        }
    }

    private fun parseAndRecord(data: JsonValue, objectDigest: String, cancelled: () -> Boolean): MigrationImportResult {
        val objectFields = data.objectFields().exact("transactionLog", "listOfCredentials", "nonDeviceBoundCredentials")
        // This local profile selects no historical records for cross-unit transfer.
        require(objectFields.array("transactionLog").isEmpty())
        val metadataRows = objectFields.array("listOfCredentials")
        val entries = objectFields.array("nonDeviceBoundCredentials")
        require(metadataRows.size + entries.size <= MAX_ITEMS)
        val metadata = metadataRows.map(::parseInfo)
        val identities = metadata.map { it.identity() }.toMutableSet()
        if (identities.size != metadata.size) failMigration(MigrationReason.CONFLICT)
        val credentialDigests = mutableSetOf<String>()
        val staged = entries.map { row ->
            if (cancelled()) failMigration(MigrationReason.CANCELLED)
            val fields = row.objectFields().exact("format", "credential")
            val credential = (fields["credential"] as? JsonCredential)?.bytes
            val format = (fields["format"] as? JsonString)?.value
            val validation = if (credential == null || credential.isEmpty() || format == null) TransferValidation.failed(MigrationReason.INVALID_SCHEMA)
            else {
                if (!credentialDigests.add(digest(credential))) failMigration(MigrationReason.CONFLICT)
                validateFull(format, credential)
            }
            validation.info?.let {
                if (!identities.add(it.identity())) failMigration(MigrationReason.CONFLICT)
            }
            StagedTransfer(credential, validation)
        }
        if (cancelled()) failMigration(MigrationReason.CANCELLED)
        val pendingReissuances = metadata.mapIndexed { position, info ->
            record(objectDigest, MigrationImportedItem(position, info.credentialIdentifier,
                MigrationDisposition.PENDING, MigrationReason.REISSUANCE_REQUIRED), reissuance = info)
        }
        val full = staged.mapIndexed { index, transfer ->
            val validation = transfer.validation
            record(objectDigest, MigrationImportedItem(metadata.size + index, validation.info?.credentialIdentifier,
                validation.disposition, validation.reason),
                credential = transfer.bytes.takeIf { validation.disposition == MigrationDisposition.SUCCESS })
        }
        return MigrationImportResult(pendingReissuances + full)
    }

    private fun record(
        digest: String,
        item: MigrationImportedItem,
        reissuance: MigrationCredentialInfo? = null,
        credential: ByteArray? = null,
    ): MigrationImportedItem = try {
        destination.record(digest, item, reissuance, credential)
    } catch (_: Exception) {
        val failed = item.copy(disposition = MigrationDisposition.FAILURE, reason = MigrationReason.STORAGE_FAILURE)
        try {
            destination.record(digest, failed)
        } catch (_: Exception) {
            failed
        }
    }

    /** The admitted synthetic non-device-bound schema is an issuer-signed membership JWT. */
    private fun validateFull(format: String, credential: ByteArray): TransferValidation {
        val parsed = try {
            require(format == "jwt_vc_json" && credential.size in 1..MAX_CREDENTIAL_BYTES)
            SyntheticTransferCredential.parse(credential)
        } catch (_: IllegalArgumentException) {
            return TransferValidation.failed(MigrationReason.INVALID_SCHEMA)
        }
        return try {
            validateParsedFull(format, parsed)
        } finally {
            parsed.signingInput.fill(0)
            parsed.signature.fill(0)
        }
    }

    private fun validateParsedFull(format: String, parsed: SyntheticTransferCredential): TransferValidation {
        val admission = when (val issuer = trust.issuer(parsed.issuer, parsed.keyId)) {
            MigrationIssuerTrust.Unauthorized -> return TransferValidation.failed(MigrationReason.UNAUTHORIZED_ISSUER)
            MigrationIssuerTrust.Unavailable -> return TransferValidation.pending(MigrationReason.ISSUER_UNAVAILABLE)
            is MigrationIssuerTrust.Authorized -> issuer
        }
        val info = admission.info
        if (info.format != format || info.credentialIdentifier != parsed.credentialType ||
            info.supplyPointURL != parsed.issuer) return TransferValidation.failed(MigrationReason.INVALID_SCHEMA)
        val verified = try {
            EcdsaP1363.verify(admission.publicKey, parsed.signingInput, parsed.signature)
        } catch (_: GeneralSecurityException) {
            false
        } catch (_: IllegalArgumentException) {
            false
        }
        if (!verified) return TransferValidation.failed(MigrationReason.INVALID_SIGNATURE)
        val now = clock.instant()
        if (parsed.expiry <= now) return TransferValidation.failed(MigrationReason.EXPIRED_CREDENTIAL, info)
        return when (trust.status(parsed.issuer, parsed.credentialId, now)) {
            MigrationCredentialStatus.VALID -> TransferValidation(info, MigrationDisposition.SUCCESS)
            MigrationCredentialStatus.INVALID -> TransferValidation.failed(MigrationReason.STATUS_INVALID, info)
            MigrationCredentialStatus.UNAVAILABLE -> TransferValidation.pending(MigrationReason.STATUS_UNAVAILABLE, info)
        }
    }

    fun recordReissuance(
        transactionId: String,
        provider: HistoryParty,
        credentialType: String,
        registrarUrl: String,
        disposition: MigrationDisposition,
        userTriggered: Boolean,
    ): LocalHistoryRecord {
        requireProfile()
        val issued = disposition == MigrationDisposition.SUCCESS
        val time = clock.instant().truncatedTo(java.time.temporal.ChronoUnit.SECONDS).toString()
        return history.write(LocalHistoryWriters.credentialReissuance(
            transactionId, time, issued, provider, 1, if (issued) 1 else 0, listOf(credentialType),
            if (issued) listOf(credentialType) else emptyList(), userTriggered, registrarUrl,
            when (disposition) {
                MigrationDisposition.SUCCESS -> null
                MigrationDisposition.PENDING -> MigrationReason.REISSUANCE_REQUIRED.name
                MigrationDisposition.FAILURE -> MigrationReason.REISSUANCE_FAILED.name
            },
        ))
    }

    private fun requireLock(lock: MigrationOwnerLock) {
        if (lock.profileId != TS10_MIGRATION_PROFILE || lock.schemaSha256 != ts10MigrationSchemaDigest) {
            failMigration(MigrationReason.UNSUPPORTED_PROFILE)
        }
    }

    private fun requireProfile() {
        val active = try {
            catalogue.current()
        } catch (_: CatalogueAdmissionFailure) {
            failMigration(MigrationReason.UNSUPPORTED_PROFILE)
        }
        if (active.migrationSchemaDigest != ts10MigrationSchemaDigest) failMigration(MigrationReason.UNSUPPORTED_PROFILE)
    }

    @Synchronized
    private fun <T> withHistory(
        id: String, action: MigrationHistoryAction, password: ByteArray, operation: () -> T,
    ): T = try {
        requireProfile()
        val time = clock.instant().truncatedTo(java.time.temporal.ChronoUnit.SECONDS).toString()
        val provisional = LocalHistoryWriters.migration(id, time, action, MigrationDisposition.PENDING)
        LocalHistoryFieldOracle.verify(provisional)
        require(history.record(id) == null) { "migration transaction already exists" }
        val result = try {
            operation()
        } catch (failure: Exception) {
            val reason = when (failure) {
                is MigrationFailure -> failure.reason
                is IllegalArgumentException -> MigrationReason.MALFORMED
                is GeneralSecurityException -> MigrationReason.AUTHENTICATION_FAILED
                else -> MigrationReason.STORAGE_FAILURE
            }
            history.write(LocalHistoryWriters.migration(id, time, action, MigrationDisposition.FAILURE, reason))
            failMigration(reason)
        }
        val imported = result as? MigrationImportResult
        val disposition = imported?.disposition ?: MigrationDisposition.SUCCESS
        val partial = disposition == MigrationDisposition.PENDING &&
            imported?.items?.any { it.disposition == MigrationDisposition.SUCCESS } == true
        history.write(LocalHistoryWriters.migration(id, time, action, disposition,
            MigrationReason.PARTIAL_IMPORT.takeIf { partial }))
        result
    } finally {
        password.fill(0)
    }

    private data class StagedTransfer(val bytes: ByteArray?, val validation: TransferValidation)

    private data class TransferValidation(
        val info: MigrationCredentialInfo?, val disposition: MigrationDisposition, val reason: MigrationReason? = null,
    ) {
        companion object {
            fun failed(reason: MigrationReason, info: MigrationCredentialInfo? = null) =
                TransferValidation(info, MigrationDisposition.FAILURE, reason)
            fun pending(reason: MigrationReason, info: MigrationCredentialInfo? = null) =
                TransferValidation(info, MigrationDisposition.PENDING, reason)
        }
    }

    companion object {
        const val MAX_BYTES = 2 * 1024 * 1024
        private const val MAX_ITEMS = 128
        private const val MAX_CREDENTIAL_BYTES = 64 * 1024
    }
}

private data class SyntheticTransferCredential(
    val issuer: String, val keyId: String, val credentialId: String, val credentialType: String,
    val expiry: Instant, val signingInput: ByteArray, val signature: ByteArray,
) {
    companion object {
        fun parse(bytes: ByteArray): SyntheticTransferCredential {
            require(bytes.all { it.toInt().toChar().isCompactCredentialCharacter() })
            val firstDot = bytes.indexOf('.'.code.toByte())
            val lastDot = bytes.lastIndexOf('.'.code.toByte())
            require(firstDot > 0 && lastDot > firstDot + 1 && lastDot < bytes.lastIndex)
            fun objectAt(start: Int, end: Int): Map<String, JsonValue> {
                val decoded = decodeSegment(bytes, start, end)
                return try {
                    CanonicalJson.withParsedCredentials(decoded) { it.objectFields() }
                } finally {
                    decoded.fill(0)
                }
            }
            val header = objectAt(0, firstDot).exact("alg", "kid", "typ")
            require(header.text("alg") == "ES256" && header.text("typ") == "JWT")
            val payload = objectAt(firstDot + 1, lastDot).exact("iss", "jti", "exp", "vc")
            val vc = payload.getValue("vc").objectFields().exact("type", "credentialSubject")
            val types = vc.array("type").map { (it as? JsonString)?.value }
            require(types == listOf("VerifiableCredential", "SyntheticMembershipCredential"))
            val subject = vc.getValue("credentialSubject").objectFields().exact("member")
            require(subject["member"] is JsonBoolean)
            val expiry = requireNotNull((payload["exp"] as? JsonNumber)?.value)
            require(expiry in 1..253_402_300_799)
            val id = payload.text("jti")
            val issuer = payload.text("iss")
            val kid = header.text("kid")
            require(issuer.validMigrationText(512) && isHttps(issuer))
            require(id.matches(Regex("[A-Za-z0-9_-]{1,128}")) && kid.matches(Regex("[A-Za-z0-9_.-]{1,128}")))
            val signature = decodeSegment(bytes, lastDot + 1, bytes.size)
            return SyntheticTransferCredential(issuer, kid, id, types[1]!!, Instant.ofEpochSecond(expiry),
                bytes.copyOfRange(0, lastDot), signature)
        }
    }
}

private fun decodeSegment(bytes: ByteArray, start: Int, end: Int): ByteArray {
    val segment = bytes.copyOfRange(start, end)
    try {
        val decoder = java.util.Base64.getUrlDecoder()
        val decoded = decoder.decode(segment)
        val canonical = java.util.Base64.getUrlEncoder().withoutPadding().encode(decoded)
        try {
            if (!canonical.contentEquals(segment)) {
                decoded.fill(0)
                throw IllegalArgumentException("noncanonical credential encoding")
            }
            return decoded
        } finally {
            canonical.fill(0)
        }
    } finally {
        segment.fill(0)
    }
}

private class MigrationPlaintext {
    private val bytes = ByteArray(Ts10Migration.MAX_BYTES)
    private var length = 0

    fun append(text: String) = append(text.toByteArray(Charsets.US_ASCII))

    fun append(value: ByteArray) {
        require(value.size <= bytes.size - length) { "migration payload exceeds limit" }
        value.copyInto(bytes, length)
        length += value.size
    }

    fun copyBytes(): ByteArray = bytes.copyOf(length)
    fun clear() = bytes.fill(0)
}

private val ts10Formats = setOf("jwt_vc_json", "ldp_vc", "mso_mdoc", "dc+sd-jwt")

private fun isHttps(value: String): Boolean = try {
    val uri = URI(value)
    uri.scheme == "https" && uri.host != null && uri.userInfo == null && uri.fragment == null
} catch (_: java.net.URISyntaxException) {
    false
}

private fun String.validMigrationText(max: Int) = length in 1..max && isNotBlank() && none(Char::isISOControl)
private fun MigrationCredentialInfo.identity() = listOf(credentialIdentifier, format, supplyPointURL)
private fun MigrationCredentialInfo.toJson(): JsonObject = CanonicalJson.obj(
    "credentialIdentifier" to JsonString(credentialIdentifier), "format" to JsonString(format),
    "issuerIdentifier" to JsonArray(issuerIdentifier.map {
        CanonicalJson.obj("type" to JsonString(it.type), "identifier" to JsonString(it.identifier))
    }),
    "issuerType" to JsonString(issuerType), "issuerName" to JsonString(issuerName),
    "supplyPointURL" to JsonString(supplyPointURL),
)

private fun parseInfo(row: JsonValue): MigrationCredentialInfo {
    val fields = row.objectFields().exact("credentialIdentifier", "format", "issuerIdentifier",
        "issuerType", "issuerName", "supplyPointURL")
    return MigrationCredentialInfo(fields.text("credentialIdentifier"), fields.text("format"),
        fields.array("issuerIdentifier").map {
            val identifier = it.objectFields().exact("type", "identifier")
            MigrationIssuerIdentifier(identifier.text("type"), identifier.text("identifier"))
        }, fields.text("issuerType"), fields.text("issuerName"), fields.text("supplyPointURL"))
}

internal fun Map<String, JsonValue>.exact(vararg names: String): Map<String, JsonValue> {
    require(keys == names.toSet()) { "unexpected JSON fields" }
    return this
}

private fun Map<String, JsonValue>.array(name: String): List<JsonValue> =
    requireNotNull((this[name] as? JsonArray)?.values) { "expected array field: $name" }

internal fun failMigration(reason: MigrationReason): Nothing = throw MigrationFailure(reason)
