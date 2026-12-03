package bg.openwallet.infra.keys

import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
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
    val fields = setOf("iss", "sub", "iat", "exp", "ttl", "status_list", "profile_id", "run_id") +
        if (pid) setOf("pid_status_epoch") else emptySet()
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
        requirePackedStatusList(decodeCanonical(status.text("lst")), type.bits)
        FinalStatusList(type.name, uri, if (pid) payload.integer("pid_status_epoch").also { require(it >= 0) } else null)
    }
}

private fun requirePackedStatusList(compressed: ByteArray, bits: Int) {
    val expected = 16_384 * bits / 8
    val packed = ByteArray(expected + 1)
    val inflater = Inflater()
    try {
        inflater.setInput(compressed)
        var length = 0
        while (!inflater.finished() && length < packed.size) {
            val count = inflater.inflate(packed, length, packed.size - length)
            require(count > 0 || inflater.finished())
            length += count
        }
        require(inflater.finished() && inflater.remaining == 0 && length == expected)
        if (bits == 2) {
            // Each pair of adjacent set bits would encode the reserved value 3.
            require(packed.none { value -> (value.toInt() and (value.toInt() ushr 1) and 0x55) != 0 })
        }
    } finally { inflater.end() }
}

internal fun validateFinalPidTemplate(
    template: FinalJwsDigestTemplate, lists: List<FinalStatusList>, kid: String, horizon: RunHorizon,
): String {
    // Every replacement changes between trials, including across slots.
    val first = lists.indices.map { it.toString(16).padStart(64, '0') }
    val second = lists.indices.map { it.toString(16).padStart(64, 'f') }
    val predecessor = requireFinalPidSnapshot(template.signingInput(first), lists, first, kid, horizon)
    require(requireFinalPidSnapshot(template.signingInput(second), lists, second, kid, horizon) == predecessor)
    return predecessor
}

internal fun requireFinalPidSnapshot(
    input: ByteArray, lists: List<FinalStatusList>, digests: List<String>, kid: String, horizon: RunHorizon,
): String {
    require(input.size <= MAX_COMPACT_CHAIN_BYTES - COMPACT_ES256_SUFFIX_BYTES)
    val snapshot = publicationSigningInput(input, kid, "application/vnd.bg-open-wallet.pid-status-snapshot.v1+jws")
    require(snapshot.members.keys == setOf("profile_id", "run_id", "sequence", "issued_at", "expires_at",
        "previous_digest", "pid_mdoc_lists", "pid_sd_jwt_vc_lists"))
    val epoch = snapshot.integer("sequence")
    val predecessor = snapshot.text("previous_digest")
    require(snapshot.text("profile_id") == horizon.profileId && snapshot.text("run_id") == horizon.runId &&
        ChainWindow.timestamp(snapshot.text("issued_at")) == horizon.expiresAt &&
        ChainWindow.timestamp(snapshot.text("expires_at")) == horizon.expiresAt.plus(ChainWindow.finalHeadValidity) &&
        epoch >= 0 && predecessor.matches(publicationDigestPattern) && lists.all { it.epoch == epoch })
    var index = 0
    for ((field, type) in listOf("pid_mdoc_lists" to StatusType.PID_MDOC, "pid_sd_jwt_vc_lists" to StatusType.PID_SD_JWT_VC)) {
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
    return predecessor
}

private fun JsonObject.text(name: String) = members.getValue(name).stringValue()
private fun JsonObject.integer(name: String) = members.getValue(name).integerValue()
