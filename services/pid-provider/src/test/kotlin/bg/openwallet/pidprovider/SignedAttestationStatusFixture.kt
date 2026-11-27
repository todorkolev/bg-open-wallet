package bg.openwallet.pidprovider

import java.io.ByteArrayOutputStream
import java.time.Instant
import java.util.Base64
import java.util.zip.DeflaterOutputStream

internal fun signedAttestationStatusProjection(
    role: AttestationSignerRole,
    signer: AttestationCertFixture,
    runId: String,
    uri: String,
    issuedAt: Instant,
    invalidIndices: Set<Int> = emptySet(),
    expiresAt: Instant = issuedAt.plusSeconds(2_678_400),
): String {
    val logicalKeyId = when (role) {
        AttestationSignerRole.WIA -> "wia-status-signer"
        AttestationSignerRole.KA -> "ka-status-signer"
    }
    val x5c = JSON.createArrayNode().add(Base64.getEncoder().encodeToString(signer.leaf.encoded))
    val header = JSON.createObjectNode().put("alg", "ES256").put("typ", "statuslist+jwt")
        .put("kid", deriveKeyVersionId(logicalKeyId, signer.leafKey.public)).set("x5c", x5c)
    val packed = ByteArray(2048)
    invalidIndices.forEach { index ->
        packed[index / 8] = (packed[index / 8].toInt() or (1 shl (index % 8))).toByte()
    }
    val compressed = ByteArrayOutputStream()
    DeflaterOutputStream(compressed).use { it.write(packed) }
    val status = JSON.createObjectNode().put("bits", 1).put("lst", B64.encodeToString(compressed.toByteArray()))
    val payload = JSON.createObjectNode().put("iss", "https://status.bg-open-wallet.test").put("sub", uri)
        .put("iat", issuedAt.epochSecond).put("exp", expiresAt.epochSecond).put("ttl", 900)
        .put("run_id", runId).put("profile_id", BaselineOracle.profileId).set("status_list", status)
    return Jose.sign(header, payload, signer.leafKey, logicalKeyId)
}
