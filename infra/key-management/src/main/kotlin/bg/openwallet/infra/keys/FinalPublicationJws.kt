package bg.openwallet.infra.keys

import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.time.Instant
import java.util.Base64
import java.util.HexFormat
import java.util.zip.Inflater

internal val publicationDigestPattern = Regex("[0-9a-f]{64}")
internal const val MAX_COMPACT_CHAIN_BYTES = 262_144
private const val COMPACT_ES256_SUFFIX_BYTES = 87 // Separator plus base64url of 64 P1363 octets.
private const val STATUS_ORIGIN = "https://status.bg-open-wallet.test"

internal fun compactJwsDigest(input: ByteArray, signature: ByteArray): String {
    val digest = MessageDigest.getInstance("SHA-256")
    digest.update(input)
    digest.update('.'.code.toByte())
    return HexFormat.of().formatHex(digest.digest(
        Base64.getUrlEncoder().withoutPadding().encode(RunBootstrapJws.derToJose(signature))))
}

private fun decodeCanonical(segment: String, standard: Boolean = false): ByteArray {
    val decoder = if (standard) Base64.getDecoder() else Base64.getUrlDecoder()
    val encoder = if (standard) Base64.getEncoder() else Base64.getUrlEncoder().withoutPadding()
    return decoder.decode(segment).also { require(encoder.encodeToString(it) == segment) }
}

internal fun canonicalJwsSegment(segment: String): JsonObject {
    val bytes = decodeCanonical(segment)
    val json = StrictJson.parse(bytes).objectValue()
    require(CanonicalJson.bytes(json).contentEquals(bytes))
    return json
}

internal fun publicationType(input: ByteArray): String {
    val end = input.indexOf('.'.code.toByte())
    require(end > 0)
    return canonicalJwsSegment(input.copyOf(end).toString(Charsets.US_ASCII)).text("typ")
}

internal fun publicationSigningInput(input: ByteArray, kid: String, typ: String): JsonObject {
    val parts = input.toString(Charsets.US_ASCII).split('.', limit = 3)
    require(parts.size == 2)
    val header = canonicalJwsSegment(parts[0])
    require(header.members.keys == setOf("alg", "kid", "typ") &&
        header.text("alg") == "ES256" && header.text("kid") == kid && header.text("typ") == typ)
    return canonicalJwsSegment(parts[1])
}

private enum class StatusType(val domain: String, val namespace: String, val bits: Int) {
    WIA_CLIENT_STATUS("wia-status", "wia", 1),
    KA_KEY_STORAGE_STATUS("ka-status", "ka", 1),
    PROOF_OF_AGE_MDOC("poa-status", "poa", 1),
    PID_MDOC("pid-status", "pid-mdoc", 2),
    PID_SD_JWT_VC("pid-status", "pid-sd-jwt", 2);

    fun matches(uri: String, runId: String): Boolean {
        val prefix = "$STATUS_ORIGIN/$namespace/v1/$runId/"
        return uri.startsWith(prefix) && uri.substring(prefix.length).let {
            it.matches(listId) && it != "." && it != ".."
        }
    }

    private companion object {
        val listId = Regex("[A-Za-z0-9._~-]+")
    }
}

/** Digest row shared by the final projection producer and the broker's exact wire validation. */
data class FinalStatusListDigest(val statusType: String, val listUri: String, val compactJwtSha256: String) {
    companion object {
        fun requireComplete(rows: List<FinalStatusListDigest>, runId: String) {
            requireOrdered(rows, runId)
            require(rows.map { it.statusType }.toSet() == StatusType.entries.map { it.name }.toSet())
        }

        fun requireOrdered(rows: List<FinalStatusListDigest>, runId: String) {
            require(rows.isNotEmpty())
            var previous: FinalStatusListDigest? = null
            for (row in rows) {
                require(StatusType.valueOf(row.statusType).matches(row.listUri, runId) &&
                    row.compactJwtSha256.matches(publicationDigestPattern))
                require(previous == null || compareValuesBy(previous, row, { it.statusType }, { it.listUri }) < 0)
                previous = row
            }
        }
    }
}

internal data class FinalStatusList(val statusType: String, val uri: String, val epoch: Long?)

internal fun requireFinalStatusLists(
    inputs: List<ByteArray>, domain: String, kid: String, spki: ByteArray, horizon: RunHorizon,
    certificateDigest: String?,
): List<FinalStatusList> {
    val types = StatusType.entries.filter { it.domain == domain }
    val pid = domain == "pid-status"
    val fields = statusListFields(domain)
    val seenUris = HashSet<String>()
    var validatedCertificate: String? = null
    return inputs.map { input ->
        require(input.size <= MAX_COMPACT_CHAIN_BYTES - COMPACT_ES256_SUFFIX_BYTES)
        val parts = input.toString(Charsets.US_ASCII).split('.', limit = 3)
        require(parts.size == 2)
        val header = canonicalJwsSegment(parts[0])
        require(header.members.keys == setOf("alg", "kid", "typ", "x5c") && header.text("alg") == "ES256" &&
            header.text("typ") == "statuslist+jwt" && header.text("kid") == kid)
        val certificate = header.members.getValue("x5c").arrayValue().values.single().stringValue()
        if (validatedCertificate == null) {
            val der = decodeCanonical(certificate, standard = true)
            val leaf = CertificateFactory.getInstance("X.509").generateCertificate(der.inputStream()) as X509Certificate
            require(leaf.encoded.contentEquals(der) && leaf.publicKey.encoded.contentEquals(spki) &&
                leaf.basicConstraints == -1 && leaf.extendedKeyUsage == null && leaf.keyUsage?.get(0) != false &&
                leaf.notBefore.toInstant() <= horizon.runStart &&
                leaf.notAfter.toInstant() >= horizon.expiresAt.plus(ChainWindow.finalHeadValidity))
            if (certificateDigest != null) {
                require(RunCertificatePlan.sha256(der) == certificateDigest)
            }
            validatedCertificate = certificate
        } else require(certificate == validatedCertificate)

        val payload = canonicalJwsSegment(parts[1])
        require(payload.members.keys == fields && payload.text("iss") == STATUS_ORIGIN &&
            payload.text("profile_id") == horizon.profileId && payload.text("run_id") == horizon.runId &&
            payload.integer("iat") == horizon.expiresAt.epochSecond &&
            payload.integer("exp") == horizon.expiresAt.plus(ChainWindow.finalHeadValidity).epochSecond &&
            payload.integer("ttl") == 900L)
        val uri = payload.text("sub")
        val type = types.single { it.matches(uri, horizon.runId) }
        require(seenUris.add(uri))
        val status = payload.members.getValue("status_list").objectValue()
        require(status.members.keys == setOf("bits", "lst") && status.integer("bits") == type.bits.toLong())
        requireFinalStatusPacking(status.text("lst"), type.bits)
        FinalStatusList(type.name, uri, if (pid) payload.integer("pid_status_epoch").also { require(it >= 0) } else null)
    }
}

/**
 * Frozen per-index layout of one 16,384-entry status list at teardown: every assigned index must
 * become INVALID (1), every fixed decoy must preserve its exact value at its exact index, and
 * every remaining unused allocatable index must remain VALID (0).
 */
data class FrozenFinalListLayout(
    val assignedIndices: Set<Int>,
    val decoyValidIndices: Set<Int>,
    val decoyInvalidIndices: Set<Int>,
    val decoySuspendedIndices: Set<Int> = emptySet(),
)

/** Validates the canonical compressed final bitmap and the observable fixed-decoy counts. */
fun requireFinalStatusPacking(encoded: String, bits: Int) =
    requireFinalStatusPacking(encoded, bits, null)

/** Validates the canonical compressed final bitmap, aggregate counts, and optional per-index layout. */
fun requireFinalStatusPacking(encoded: String, bits: Int, layout: FrozenFinalListLayout?) {
    require(bits == 1 || bits == 2)
    val compressed = decodeCanonical(encoded)
    val expected = 16_384 * bits / 8
    val packed = ByteArray(expected + 1)
    val inflater = Inflater()
    try {
        inflater.setInput(compressed)
        var length = 0
        while (!inflater.finished() && length < packed.size) {
            require(!inflater.needsDictionary())
            val count = inflater.inflate(packed, length, packed.size - length)
            require(count > 0 || inflater.finished())
            length += count
        }
        require(inflater.finished() && inflater.remaining == 0 && length == expected)
        if (bits == 1) {
            val invalid = (0 until expected).sumOf { Integer.bitCount(packed[it].toInt() and 0xff) }
            require(invalid in 4_096..13_312)
        } else {
            val counts = IntArray(4)
            for (index in 0 until expected) {
                val octet = packed[index].toInt()
                for (offset in 0..6 step 2) counts[(octet ushr offset) and 3]++
            }
            require(counts[3] == 0 && counts[2] == 2_048 && counts[1] in 2_048..11_264)
        }
        if (layout != null) {
            requireFinalListLayout(packed, bits, layout)
        }
    } finally { inflater.end() }
}

private fun requireFinalListLayout(packed: ByteArray, bits: Int, layout: FrozenFinalListLayout) {
    val expectedValidDecoys = 3_072
    val expectedInvalidDecoys = if (bits == 1) 4_096 else 2_048
    val expectedSuspendedDecoys = if (bits == 1) 0 else 2_048
    require(layout.decoyValidIndices.size == expectedValidDecoys)
    require(layout.decoyInvalidIndices.size == expectedInvalidDecoys)
    require(layout.decoySuspendedIndices.size == expectedSuspendedDecoys)
    require(layout.assignedIndices.size in 0..9_216)
    val expectedStates = ByteArray(16_384) // 0 = VALID (unused allocatable or valid decoy)
    val seen = BooleanArray(16_384)
    fun mark(indices: Set<Int>, value: Byte) {
        for (index in indices) {
            require(index in 0 until 16_384 && !seen[index])
            seen[index] = true
            expectedStates[index] = value
        }
    }
    mark(layout.assignedIndices, 1)
    mark(layout.decoyValidIndices, 0)
    mark(layout.decoyInvalidIndices, 1)
    mark(layout.decoySuspendedIndices, 2)
    val entriesPerByte = 8 / bits
    val mask = (1 shl bits) - 1
    for (index in 0 until 16_384) {
        val actual = ((packed[index / entriesPerByte].toInt() and 0xff) ushr ((index % entriesPerByte) * bits)) and mask
        require(actual == expectedStates[index].toInt())
    }
}

internal const val PID_SNAPSHOT_TYP = "application/vnd.bg-open-wallet.pid-status-snapshot.v1+jws"

internal data class PidSnapshotLink(val sequence: Long, val previousDigest: String, val issuedAt: Instant)

internal fun requireOrdinaryStatusInput(
    input: ByteArray, domain: String, kid: String, horizon: RunHorizon, now: Instant,
): PidSnapshotLink? {
    require(input.size <= MAX_COMPACT_CHAIN_BYTES - COMPACT_ES256_SUFFIX_BYTES)
    if (domain == "pid-status" && publicationType(input) == PID_SNAPSHOT_TYP) {
        val payload = publicationSigningInput(input, kid, PID_SNAPSHOT_TYP)
        require(payload.members.keys == pidSnapshotFields)
        val link = pidSnapshotLink(payload, horizon)
        require(link.issuedAt >= horizon.runStart && link.issuedAt < horizon.expiresAt && link.issuedAt <= now.plusSeconds(300))
        ChainWindow.requireExact(link.issuedAt, ChainWindow.timestamp(payload.text("expires_at")), horizon)
        for ((field, type) in pidSnapshotLanes) {
            var previous = ""
            val rows = payload.members.getValue(field).arrayValue().values
            require(rows.isNotEmpty())
            for (row in rows.map(JsonValue::objectValue)) {
                val uri = row.text("uri")
                require(row.members.keys == setOf("uri", "compact_jws_sha256") && uri > previous &&
                    type.matches(uri, horizon.runId) && row.text("compact_jws_sha256").matches(publicationDigestPattern))
                previous = uri
            }
        }
        return link
    }
    val parts = input.toString(Charsets.US_ASCII).split('.', limit = 3)
    require(parts.size == 2)
    val header = canonicalJwsSegment(parts[0])
    require(header.members.keys == setOf("alg", "kid", "typ", "x5c") && header.text("alg") == "ES256" &&
        header.text("kid") == kid && header.text("typ") == "statuslist+jwt")
    val payload = canonicalJwsSegment(parts[1])
    val types = StatusType.entries.filter { it.domain == domain }
    require(payload.members.keys == statusListFields(domain) && payload.text("iss") == STATUS_ORIGIN &&
        payload.text("profile_id") == horizon.profileId && payload.text("run_id") == horizon.runId &&
        types.any { it.matches(payload.text("sub"), horizon.runId) })
    val issued = Instant.ofEpochSecond(payload.integer("iat"))
    val expires = Instant.ofEpochSecond(payload.integer("exp"))
    require(issued >= horizon.runStart && issued < horizon.expiresAt && issued <= now.plusSeconds(300) &&
        expires > issued && expires <= issued.plus(ChainWindow.finalHeadValidity) && payload.integer("ttl") == 900L)
    return null
}

private fun statusListFields(domain: String) =
    setOf("iss", "sub", "iat", "exp", "ttl", "status_list", "profile_id", "run_id") +
        if (domain == "pid-status") setOf("pid_status_epoch") else emptySet()

private val pidSnapshotFields = setOf("profile_id", "run_id", "sequence", "issued_at", "expires_at",
    "previous_digest", "pid_mdoc_lists", "pid_sd_jwt_vc_lists")
private val pidSnapshotLanes = listOf("pid_mdoc_lists" to StatusType.PID_MDOC, "pid_sd_jwt_vc_lists" to StatusType.PID_SD_JWT_VC)

private fun pidSnapshotLink(snapshot: JsonObject, horizon: RunHorizon): PidSnapshotLink {
    val link = PidSnapshotLink(snapshot.integer("sequence"), snapshot.text("previous_digest"),
        ChainWindow.timestamp(snapshot.text("issued_at")))
    require(snapshot.text("profile_id") == horizon.profileId && snapshot.text("run_id") == horizon.runId &&
        link.sequence in 1..9_007_199_254_740_991L && link.previousDigest.matches(publicationDigestPattern) &&
        link.previousDigest != "0".repeat(64))
    return link
}

internal fun validateFinalPidTemplate(
    template: FinalJwsDigestTemplate, lists: List<FinalStatusList>, kid: String, horizon: RunHorizon,
): PidSnapshotLink {
    // Every replacement changes between trials, including across slots.
    val first = lists.indices.map { it.toString(16).padStart(64, '0') }
    val second = lists.indices.map { it.toString(16).padStart(64, 'f') }
    val predecessor = requireFinalPidSnapshot(template.signingInput(first), lists, first, kid, horizon)
    require(requireFinalPidSnapshot(template.signingInput(second), lists, second, kid, horizon) == predecessor)
    return predecessor
}

internal fun requireFinalPidSnapshot(
    input: ByteArray, lists: List<FinalStatusList>, digests: List<String>, kid: String, horizon: RunHorizon,
): PidSnapshotLink {
    require(input.size <= MAX_COMPACT_CHAIN_BYTES - COMPACT_ES256_SUFFIX_BYTES)
    val snapshot = publicationSigningInput(input, kid, PID_SNAPSHOT_TYP)
    require(snapshot.members.keys == pidSnapshotFields)
    val link = pidSnapshotLink(snapshot, horizon)
    require(link.issuedAt == horizon.expiresAt &&
        ChainWindow.timestamp(snapshot.text("expires_at")) == horizon.expiresAt.plus(ChainWindow.finalHeadValidity) &&
        lists.all { it.epoch == link.sequence })
    var index = 0
    for ((field, type) in pidSnapshotLanes) {
        val rows = snapshot.members.getValue(field).arrayValue().values
        require(rows.isNotEmpty())
        var previousUri = ""
        for (row in rows.map(JsonValue::objectValue)) {
            require(index < lists.size)
            val uri = row.text("uri")
            val list = lists[index]
            require(row.members.keys == setOf("uri", "compact_jws_sha256") && uri > previousUri &&
                list.statusType == type.name && list.uri == uri && row.text("compact_jws_sha256") == digests[index])
            index++
            previousUri = uri
        }
    }
    require(index == lists.size)
    return link
}

private fun JsonObject.text(name: String) = members.getValue(name).stringValue()
private fun JsonObject.integer(name: String) = members.getValue(name).integerValue()
