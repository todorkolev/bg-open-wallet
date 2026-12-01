package bg.openwallet.validationservice

import bg.openwallet.infra.keys.JsonArray
import bg.openwallet.infra.keys.JsonObject
import bg.openwallet.infra.keys.KeyStatus
import java.time.Instant

internal data class StatusVerificationKey(val spki: ByteArray, val status: KeyStatus)

internal object StatusTrustTimeEngine {
    fun validate(
        request: StatusTrustTimeRequest,
        budget: Budget,
        statusKeyResolver: ((String, String) -> StatusVerificationKey?)? = null,
    ): List<ValidationFinding> {
        budget.check()
        val root = parseCertificate(request.trustedRootDer)
        val jws = decodeJws(request.statusListJwt)
        jws.header.exact("alg", "kid", "typ", "x5c")
        requireRule(jws.header.string("alg") == "ES256", FindingDimension.SIGNATURE, FindingCode.WRONG_ALGORITHM,
            ValidationObservation.SIGNATURE_INVALID, "status list requires ES256")
        requireRule(jws.header.string("typ") == "statuslist+jwt", FindingDimension.POLICY, FindingCode.WRONG_TYPE,
            ValidationObservation.POLICY_INVALID, "status list typ mismatch")
        val listUri = request.expectedListUri?.takeIf(String::isNotBlank)
            ?: refuse(FindingDimension.STATUS, FindingCode.STATUS_UNKNOWN, ValidationObservation.STATUS_UNKNOWN,
                "status validation requires a requested list URI")

        val signerSpki = request.statusSignerSpki ?: refuse(FindingDimension.CHAIN, FindingCode.WRONG_KEY,
            ValidationObservation.TRUST_UNKNOWN, "admitted status signer unavailable")
        val leaf = x5c(jws.header, root, request.trustedNow, exactlyOne = true).single()
        requireRule(leaf.publicKey.encoded.contentEquals(signerSpki), FindingDimension.CHAIN, FindingCode.WRONG_KEY,
            ValidationObservation.CHAIN_INVALID, "status leaf is not the admitted signer")
        val logicalKeyId = request.signerLogicalKeyId ?: request.expectedKid.substringBeforeLast('.', "")
        val derivedKid = "$logicalKeyId.${Encoding.b64Url(Digests.sha256(signerSpki))}"
        requireRule(logicalKeyId.isNotBlank() && request.expectedKid == derivedKid && jws.header.string("kid") == derivedKid,
            FindingDimension.SIGNATURE, FindingCode.WRONG_KEY_ID,
            ValidationObservation.SIGNATURE_INVALID, "status signer key version mismatch")
        verifyEs256(jws, leaf.publicKey)
        val signerStatus = if (statusKeyResolver == null) request.signerStatus else {
            val brokerKey = statusKeyResolver(logicalKeyId, derivedKid) ?: refuse(
                FindingDimension.CHAIN, FindingCode.WRONG_KEY, ValidationObservation.TRUST_UNKNOWN,
                "OPS-KEYS has no local lifecycle state for this status signer version",
            )
            requireRule(brokerKey.spki.contentEquals(leaf.publicKey.encoded), FindingDimension.CHAIN,
                FindingCode.WRONG_KEY, ValidationObservation.CHAIN_INVALID, "status leaf does not match the broker key")
            brokerKey.status
        }
        requireRule(signerStatus == KeyStatus.CURRENT || signerStatus == KeyStatus.RETIRED_VALIDATION_ONLY,
            FindingDimension.STATUS, FindingCode.WRONG_KEY, ValidationObservation.STATUS_INVALID,
            "status signer state is not validation-capable")

        val hasEpoch = "pid_status_epoch" in jws.payload.members
        val expectedMembers = mutableListOf("exp", "iat", "iss", "profile_id", "run_id", "status_list", "sub", "ttl")
        if (hasEpoch) expectedMembers += "pid_status_epoch"
        jws.payload.exact(*expectedMembers.toTypedArray())
        val issuedAt = epoch(jws.payload.integer("iat"), "status iat")
        val expiresAt = epoch(jws.payload.integer("exp"), "status exp")
        validateAntiRollback(request, issuedAt, jws.compact)
        requireRule(jws.payload.string("iss") == request.expectedIssuer &&
            jws.payload.string("profile_id") == request.context.profileId &&
            jws.payload.string("run_id") == request.expectedRunId,
            FindingDimension.BINDING, FindingCode.BINDING_FAILED, ValidationObservation.BINDING_INVALID,
            "status issuer/profile/run binding mismatch")
        val subject = jws.payload.string("sub")
        requireRule(subject == listUri, FindingDimension.BINDING, FindingCode.BINDING_FAILED,
            ValidationObservation.BINDING_INVALID, "status list subject does not match the requested URI")

        requireRule(jws.payload.integer("ttl") == 900L && expiresAt == issuedAt.plusSeconds(2_678_400),
            FindingDimension.POLICY, FindingCode.STATUS_LIST_PROFILE, ValidationObservation.POLICY_INVALID,
            "status TTL or hard expiry mismatch")
        requireRule(!request.trustedNow.isBefore(issuedAt) && request.trustedNow.isBefore(expiresAt) &&
            !request.trustedNow.isAfter(issuedAt.plusSeconds(2_678_400)), FindingDimension.TIME, FindingCode.EXPIRED,
            ValidationObservation.TIME_INVALID, "status list expired or not yet valid")
        requireRule(!issuedAt.isBefore(request.signingNotBefore) && issuedAt.isBefore(request.signingNotAfter),
            FindingDimension.TIME, FindingCode.TIME_ORDER, ValidationObservation.TIME_INVALID,
            "status signature time outside key interval")

        val status = jws.payload.obj("status_list")
        status.exact("bits", "lst")
        requireRule(status.integer("bits") == request.bits.toLong(), FindingDimension.STATUS,
            FindingCode.STATUS_LIST_PROFILE, ValidationObservation.STATUS_INVALID, "status bit width mismatch")
        val credentialFormat = request.expectedCredentialFormat
        requireRule(hasEpoch == (request.bits == 2) && (credentialFormat == null || hasEpoch),
            FindingDimension.STATUS, FindingCode.STATUS_LIST_PROFILE, ValidationObservation.STATUS_INVALID,
            "status list epoch does not match the requested list profile")
        if (hasEpoch) {
            if (credentialFormat == null) {
                refuse(FindingDimension.STATUS, FindingCode.STATUS_UNKNOWN, ValidationObservation.STATUS_UNKNOWN,
                    "PID status validation requires a requested credential format")
            }
            validateSnapshot(request, jws, listUri, credentialFormat, budget, statusKeyResolver)
        }
        requireRule(request.index in 0 until 16_384, FindingDimension.STATUS, FindingCode.STATUS_INVALID,
            ValidationObservation.STATUS_INVALID, "status index outside list")
        val values = inflateStatus(status.string("lst"), request.bits)
        when (values[request.index]) {
            0 -> Unit
            1 -> refuse(FindingDimension.STATUS, FindingCode.STATUS_INVALID, ValidationObservation.REVOKED,
                "status entry is INVALID")
            2 -> refuse(FindingDimension.STATUS, FindingCode.STATUS_SUSPENDED, ValidationObservation.STATUS_INVALID,
                "status entry is SUSPENDED")
            else -> refuse(FindingDimension.STATUS, FindingCode.STATUS_INVALID, ValidationObservation.STATUS_INVALID,
                "status entry is reserved")
        }

        return successFindings("status/trust/time exact JWT, chain, time, status and snapshot policy")
    }

    private fun validateAntiRollback(request: StatusTrustTimeRequest, issuedAt: Instant, compact: ByteArray) {
        val priorAt = request.priorAcceptedIssuedAt
        val priorDigest = request.priorAcceptedCompactSha256
        requireRule((priorAt == null) == (priorDigest == null), FindingDimension.STATUS,
            FindingCode.STATUS_ROLLBACK, ValidationObservation.STATUS_UNKNOWN,
            "status anti-rollback state is incomplete")
        if (priorAt == null || priorDigest == null) return
        requireRule(priorDigest.matches(Regex("^[0-9a-f]{64}$")), FindingDimension.STATUS,
            FindingCode.STATUS_ROLLBACK, ValidationObservation.STATUS_UNKNOWN,
            "status anti-rollback digest is malformed")
        requireRule(!issuedAt.isBefore(priorAt) &&
            (issuedAt != priorAt || priorDigest == Digests.sha256Hex(compact)), FindingDimension.STATUS,
            FindingCode.STATUS_ROLLBACK, ValidationObservation.STATUS_INVALID,
            "status list is a lower-iat rollback or same-iat fork")
    }

    private fun validateSnapshot(
        request: StatusTrustTimeRequest,
        listJws: CompactJws,
        listUri: String,
        credentialFormat: PidCredentialFormat,
        budget: Budget,
        statusKeyResolver: ((String, String) -> StatusVerificationKey?)? = null,
    ) {
        val compact = request.pidSnapshotJws ?: refuse(FindingDimension.STATUS, FindingCode.MIXED_STATUS_EPOCH,
            ValidationObservation.STATUS_INVALID, "PID list requires one complete signed snapshot")
        val spki = request.snapshotSignerSpki ?: refuse(FindingDimension.CHAIN,
            FindingCode.WRONG_KEY, ValidationObservation.TRUST_UNKNOWN, "snapshot signer unavailable")
        budget.check()
        val snapshot = decodeJws(compact)
        snapshot.header.exact("alg", "kid", "typ")
        requireRule(snapshot.header.string("alg") == "ES256" &&
            snapshot.header.string("typ") == "application/vnd.bg-open-wallet.pid-status-snapshot.v1+jws",
            FindingDimension.POLICY, FindingCode.WRONG_TYPE, ValidationObservation.POLICY_INVALID,
            "PID snapshot header mismatch")
        val expectedKid = "pid-status-signer.${Encoding.b64Url(Digests.sha256(spki))}"
        requireRule(snapshot.header.string("kid") == expectedKid, FindingDimension.SIGNATURE, FindingCode.WRONG_KEY_ID,
            ValidationObservation.SIGNATURE_INVALID, "snapshot signer mismatch")
        verifyEs256(snapshot, publicKey(spki))
        if (statusKeyResolver != null) {
            val brokerKey = statusKeyResolver("pid-status-signer", expectedKid) ?: refuse(
                FindingDimension.CHAIN, FindingCode.WRONG_KEY, ValidationObservation.TRUST_UNKNOWN,
                "OPS-KEYS has no local lifecycle state for this snapshot signer version",
            )
            requireRule(brokerKey.spki.contentEquals(spki), FindingDimension.CHAIN,
                FindingCode.WRONG_KEY, ValidationObservation.CHAIN_INVALID, "snapshot signer does not match the broker key")
            requireRule(brokerKey.status == KeyStatus.CURRENT || brokerKey.status == KeyStatus.RETIRED_VALIDATION_ONLY,
                FindingDimension.STATUS, FindingCode.WRONG_KEY, ValidationObservation.STATUS_INVALID,
                "snapshot signer state is not validation-capable")
        }
        snapshot.payload.exact("expires_at", "issued_at", "pid_mdoc_lists", "pid_sd_jwt_vc_lists",
            "previous_digest", "profile_id", "run_id", "sequence")
        val sequence = snapshot.payload.integer("sequence")
        requireRule(sequence == request.expectedSnapshotEpoch && listJws.payload.integer("pid_status_epoch") == sequence,
            FindingDimension.STATUS, FindingCode.MIXED_STATUS_EPOCH, ValidationObservation.STATUS_INVALID,
            "PID snapshot/list epoch mismatch")
        requireRule(snapshot.payload.string("profile_id") == request.context.profileId &&
            snapshot.payload.string("run_id") == request.expectedRunId,
            FindingDimension.BINDING, FindingCode.BINDING_FAILED, ValidationObservation.BINDING_INVALID,
            "snapshot profile/run mismatch")
        val issued = instant(snapshot.payload.string("issued_at"), "snapshot issued_at")
        val expires = instant(snapshot.payload.string("expires_at"), "snapshot expires_at")
        val validLifetime = expires == issued.plusSeconds(86_400) || expires == issued.plusSeconds(2_678_400)
        requireRule(validLifetime && !request.trustedNow.isBefore(issued) && request.trustedNow.isBefore(expires),
            FindingDimension.TIME, FindingCode.EXPIRED, ValidationObservation.TIME_INVALID, "snapshot stale")
        val digest = Digests.sha256Hex(listJws.compact)
        val mdocRows = rows(snapshot.payload.array("pid_mdoc_lists"))
        val sdJwtRows = rows(snapshot.payload.array("pid_sd_jwt_vc_lists"))
        requireRule(mdocRows.isNotEmpty() && sdJwtRows.isNotEmpty(), FindingDimension.STATUS,
            FindingCode.MIXED_STATUS_EPOCH, ValidationObservation.STATUS_INVALID,
            "PID snapshot is partial: both mso_mdoc and dc+sd-jwt list sets must be present")
        // The exact status-list JWT has no format claim. The signed snapshot assigns its format.
        val formatRows = when (credentialFormat) {
            PidCredentialFormat.MSO_MDOC -> mdocRows
            PidCredentialFormat.DC_SD_JWT -> sdJwtRows
        }
        requireRule((listUri to digest) in formatRows && (mdocRows + sdJwtRows).count { it.first == listUri } == 1,
            FindingDimension.STATUS, FindingCode.MIXED_STATUS_EPOCH, ValidationObservation.STATUS_INVALID,
            "snapshot does not bind a unique status list at the requested URI and credential format")
    }

    private fun rows(array: JsonArray): List<Pair<String, String>> {
        val result = array.values.map { value ->
            val row = value as? JsonObject ?: refuse(FindingDimension.SYNTAX, FindingCode.MALFORMED_ENCODING,
                ValidationObservation.SYNTAX_INVALID, "snapshot row is not an object")
            row.exact("compact_jws_sha256", "uri")
            row.string("uri") to row.string("compact_jws_sha256")
        }
        requireRule(result == result.sortedBy { it.first } && result.distinct() == result,
            FindingDimension.STATUS, FindingCode.MIXED_STATUS_EPOCH, ValidationObservation.STATUS_INVALID,
            "snapshot rows are not sorted unique")
        return result
    }
}

internal fun epoch(value: Long, member: String): Instant = try { Instant.ofEpochSecond(value) } catch (_: Exception) {
    refuse(FindingDimension.TIME, FindingCode.TIME_ORDER, ValidationObservation.TIME_INVALID, "$member invalid")
}

internal fun instant(value: String, member: String): Instant = try {
    Instant.parse(value).also { require(it.nano == 0 && value.endsWith("Z")) }
} catch (_: Exception) {
    refuse(FindingDimension.TIME, FindingCode.TIME_ORDER, ValidationObservation.TIME_INVALID, "$member invalid")
}

internal fun successFindings(detail: String): List<ValidationFinding> = FindingDimension.entries.map {
    ValidationFinding(it, FindingCode.VALIDATED, ValidationObservation.SUCCESS, detail)
}
