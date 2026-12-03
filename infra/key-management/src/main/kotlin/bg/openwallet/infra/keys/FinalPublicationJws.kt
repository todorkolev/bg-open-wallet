package bg.openwallet.infra.keys

import java.net.URI
import java.security.MessageDigest
import java.util.Base64
import java.util.HexFormat

internal val publicationDigestPattern = Regex("[0-9a-f]{64}")

internal fun compactJwsDigest(input: ByteArray, signature: ByteArray): String {
    val digest = MessageDigest.getInstance("SHA-256")
    digest.update(input)
    digest.update('.'.code.toByte())
    return HexFormat.of().formatHex(digest.digest(
        Base64.getUrlEncoder().withoutPadding().encode(RunBootstrapJws.derToJose(signature))))
}

internal fun canonicalJwsSegment(segment: String): JsonObject {
    val bytes = Base64.getUrlDecoder().decode(segment)
    require(Base64.getUrlEncoder().withoutPadding().encodeToString(bytes) == segment)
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

internal fun requireFinalPidSnapshot(
    template: FinalJwsDigestTemplate, lists: List<ByteArray>, kid: String, horizon: RunHorizon,
) {
    // Distinct stand-ins prove that each insertion lands in the matching digest field, in list order.
    val standIns = lists.indices.map { it.toString(16).padStart(64, '0') }
    val snapshot = publicationSigningInput(template.signingInput(standIns), kid,
        "application/vnd.bg-open-wallet.pid-status-snapshot.v1+jws")
    require(snapshot.members.keys == setOf("profile_id", "run_id", "sequence", "issued_at", "expires_at",
        "previous_digest", "pid_mdoc_lists", "pid_sd_jwt_vc_lists"))
    require(snapshot.text("profile_id") == horizon.profileId && snapshot.text("run_id") == horizon.runId &&
        ChainWindow.timestamp(snapshot.text("issued_at")) == horizon.expiresAt &&
        ChainWindow.timestamp(snapshot.text("expires_at")) == horizon.expiresAt.plus(ChainWindow.finalHeadValidity) &&
        snapshot.members.getValue("sequence").integerValue() >= 0 &&
        snapshot.text("previous_digest").matches(publicationDigestPattern))
    var index = 0
    val seenUris = HashSet<String>()
    for (field in listOf("pid_mdoc_lists", "pid_sd_jwt_vc_lists")) {
        val rows = snapshot.members.getValue(field).arrayValue().values
        require(rows.isNotEmpty())
        var previousUri = ""
        for (row in rows.map(JsonValue::objectValue)) {
            val uri = row.text("uri")
            val parsed = URI(uri)
            require(row.members.keys == setOf("uri", "compact_jws_sha256") && uri > previousUri && seenUris.add(uri) &&
                parsed.scheme == "https" && parsed.host != null && parsed.userInfo == null &&
                parsed.query == null && parsed.fragment == null &&
                row.text("compact_jws_sha256") == standIns[index])
            val listParts = lists[index++].toString(Charsets.US_ASCII).split('.', limit = 3)
            require(listParts.size == 2 && canonicalJwsSegment(listParts[1]).text("sub") == uri)
            previousUri = uri
        }
    }
    require(index == standIns.size)
}

private fun JsonObject.text(name: String) = members.getValue(name).stringValue()
