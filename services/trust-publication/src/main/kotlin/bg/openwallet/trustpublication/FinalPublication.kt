package bg.openwallet.trustpublication

import bg.openwallet.infra.keys.FinalStatusListDigest
import bg.openwallet.infra.keys.requireFinalStatusPacking
import tools.jackson.databind.node.ArrayNode
import tools.jackson.databind.node.ObjectNode
import java.time.Duration

/** Reads the frozen allocation inventory and exact immutable objects from the status publication store. */
interface FinalStatusPublicationSource {
    fun expectedLists(): Map<String, String>
    fun fetchList(uri: String, digest: String): ByteArray?
    fun fetchPidSnapshot(digest: String): ByteArray?
}

private fun ObjectNode.integer(name: String): Long? =
    get(name)?.takeIf { it.isIntegralNumber && it.canConvertToLong() }?.asLong()

internal fun verifyFinalStatusPublication(
    source: FinalStatusPublicationSource,
    profile: CanonicalTrustProfile,
    context: RunContext,
    decision: ObjectNode,
    rows: List<FinalStatusListDigest>,
    snapshotDigest: String,
) {
    val refusal = RefusalCode.RECOVERY_CHAIN_INVALID
    fun invalid(): Nothing = throw TrustRefusal(refusal)
    try {
        val signerByType = mapOf(
            "KA_KEY_STORAGE_STATUS" to "ka-status-signer",
            "PID_MDOC" to "pid-status-signer",
            "PID_SD_JWT_VC" to "pid-status-signer",
            "PROOF_OF_AGE_MDOC" to "poa-status-signer",
            "WIA_CLIENT_STATUS" to "wia-status-signer",
        )
        val byUri = rows.associate { it.listUri to it.statusType }
        if (byUri.size != rows.size || byUri.values.toSet() != signerByType.keys || source.expectedLists() != byUri) invalid()
        val history = (decision["key_history"] as? ArrayNode)?.filterIsInstance<ObjectNode>() ?: invalid()
        val keys = signerByType.values.toSet().associateWith { logical ->
            history.single { it.text("logical_key_id") == logical && it.text("state") == "CURRENT" }
        }
        val bootstrapVerifier = BootstrapVerifier(profile)
        val publicKeys = keys.mapValues { (_, row) ->
            val spki = bootstrapVerifier.verifyJwk(row["public_jwk"] as? ObjectNode ?: invalid())
            if (sha256Hex(spki) != row.text("spki_sha256")) invalid()
            mapOf(row.text("key_version_id") to publicKey(spki))
        }
        fun exact(bytes: ByteArray?, digest: String): ByteArray {
            if (bytes == null || bytes.size !in 1..profile.chainObjectMaximumBytes || sha256Hex(bytes) != digest) invalid()
            return bytes
        }
        val (snapshot, _) = verifyCompact(exact(source.fetchPidSnapshot(snapshotDigest), snapshotDigest),
            setOf("alg", "kid", "typ"), setOf("profile_id", "run_id", "sequence", "issued_at", "expires_at",
                "previous_digest", "pid_mdoc_lists", "pid_sd_jwt_vc_lists"),
            "ES256", "application/vnd.bg-open-wallet.pid-status-snapshot.v1+jws", publicKeys.getValue("pid-status-signer"), refusal)
        val expiry = context.teardown.plus(Duration.ofHours(profile.finalTeardownValidityHours))
        val epoch = snapshot.integer("sequence") ?: invalid()
        if (snapshot.text("profile_id") != context.profileId || snapshot.text("run_id") != context.runId ||
            snapshot.instant("issued_at") != context.teardown || snapshot.instant("expires_at") != expiry ||
            epoch !in 1..9_007_199_254_740_991L || !snapshot.text("previous_digest").matches(Regex("[0-9a-f]{64}")) ||
            snapshot.text("previous_digest") == profile.emptyChainValue) invalid()
        for ((field, type) in mapOf("pid_mdoc_lists" to "PID_MDOC", "pid_sd_jwt_vc_lists" to "PID_SD_JWT_VC")) {
            val membership = snapshot[field] as? ArrayNode ?: invalid()
            val expected = rows.filter { it.statusType == type }
            if (membership.size() != expected.size) invalid()
            membership.zip(expected).forEach { (node, row) ->
                val member = node as? ObjectNode ?: invalid()
                if (member.propertyNames().toSet() != setOf("uri", "compact_jws_sha256") ||
                    member.text("uri") != row.listUri || member.text("compact_jws_sha256") != row.compactJwtSha256) invalid()
            }
        }
        for (row in rows) {
            val logical = signerByType.getValue(row.statusType)
            val pid = logical == "pid-status-signer"
            val compact = exact(source.fetchList(row.listUri, row.compactJwtSha256), row.compactJwtSha256)
            val (payload, _) = verifyCompact(compact, setOf("alg", "kid", "typ", "x5c"),
                setOf("iss", "sub", "iat", "exp", "ttl", "status_list", "profile_id", "run_id") +
                    if (pid) setOf("pid_status_epoch") else emptySet(),
                "ES256", "statuslist+jwt", publicKeys.getValue(logical), refusal)
            val header = JSON.readTree(decodeB64(compact.toString(Charsets.US_ASCII).substringBefore('.')))
            val der = java.util.Base64.getDecoder().decode((header["x5c"] as? ArrayNode)?.single()?.asString() ?: invalid())
            if (sha256Hex(der) != keys.getValue(logical).text("certificate_der_sha256") ||
                payload.text("iss") != "https://status.bg-open-wallet.test" || payload.text("sub") != row.listUri ||
                payload.text("profile_id") != context.profileId || payload.text("run_id") != context.runId ||
                payload.integer("iat") != context.teardown.epochSecond ||
                payload.integer("exp") != expiry.epochSecond ||
                payload.integer("ttl") != 900L ||
                pid && payload.integer("pid_status_epoch") != epoch) invalid()
            val bits = if (pid) 2 else 1
            val statusList = payload["status_list"] as? ObjectNode ?: invalid()
            if (statusList.propertyNames().toSet() != setOf("bits", "lst") ||
                statusList.integer("bits") != bits.toLong()) invalid()
            requireFinalStatusPacking(statusList.text("lst"), bits)
        }
    } catch (failure: TrustRefusal) {
        throw failure
    } catch (failure: Exception) {
        throw TrustRefusal(refusal, failure)
    }
}
