package bg.openwallet.walletprovider

import java.nio.charset.StandardCharsets
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReferenceArray
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

interface KeyOperations {
    fun signEs256(logicalKeyId: String, signingInput: ByteArray): ByteArray
    fun ready(): Boolean
}

class WalletProviderConfig(
    val clientId: String,
    val runId: String,
    val plannedTeardown: Instant,
    val statusRootNotAfter: Instant,
    val wiaStatusUri: String,
    val kaStatusUri: String,
    val certificationUri: String,
    val walletCertificationUri: String,
    val walletVersion: String,
    val walletLink: String,
    x5c: List<String>,
    expectedIssuers: Map<IssuanceKind, String>,
    issuerCallbackSecret: ByteArray,
) {
    val x5c: List<String> = x5c.toList()
    val expectedIssuers: Map<IssuanceKind, String> = expectedIssuers.toMap()
    private val issuerCallbackSecretBytes = issuerCallbackSecret.copyOf()
    val issuerCallbackSecret: ByteArray get() = issuerCallbackSecretBytes.copyOf()
}

class WalletProviderService(
    private val repository: WalletRepository,
    private val webAuthnVerifier: WebAuthnVerifier,
    private val deviceEvidenceVerifier: DeviceEvidenceVerifier,
    private val keys: KeyOperations,
    private val config: WalletProviderConfig,
    private val clock: Clock,
    private val secureValues: SecureValues = SecureValues(),
    private val statusCandidate: () -> Int = { java.security.SecureRandom().nextInt(12_288) },
    private val lifecycle: WalletLifecycleService? = null,
) {
    private val repositoryReadinessInFlight = AtomicBoolean()
    private val keyReadinessInFlight = AtomicBoolean()

    @Synchronized
    fun startBootstrap(command: StartBootstrapCommand): StartBootstrapResult {
        if ((command.attemptId == null) != (command.bindingSecret == null)) {
            throw WalletProviderException("WUA_BINDING_INVALID")
        }
        if (command.attemptId != null && command.bindingSecret != null) {
            requireId(command.attemptId, "WUA_ATTEMPT_ID_INVALID")
            val existing = repository.findBootstrap(command.attemptId)
                ?: throw WalletProviderException("WUA_BOOTSTRAP_UNKNOWN")
            if (!Encoding.constantTimeEqual(
                    Encoding.sha256(command.bindingSecret.toByteArray(StandardCharsets.US_ASCII)),
                    hex(existing.bindingDigest),
                )
            ) throw WalletProviderException("WUA_BINDING_FAILED")
            return existing.result(command.bindingSecret)
        }
        val now = clock.instant()
        val attemptId = secureValues.id128()
        val bindingSecret = secureValues.sessionToken()
        val bootstrap = Bootstrap(
            attemptId,
            Encoding.sha256Hex(bindingSecret.toByteArray(StandardCharsets.US_ASCII)),
            secureValues.id128(),
            secureValues.id128(),
            secureValues.challenge256(),
            secureValues.challenge256(),
            now,
            now.plus(Duration.ofMinutes(5)),
        )
        if (!repository.insertBootstrap(bootstrap)) return startBootstrap(StartBootstrapCommand())
        return bootstrap.result(bindingSecret)
    }

    @Synchronized
    fun cancelBootstrap(attemptId: String, abandoned: Boolean) {
        val bootstrap = repository.findBootstrap(attemptId) ?: throw WalletProviderException("WUA_BOOTSTRAP_UNKNOWN")
        if (bootstrap.disposition == BootstrapDisposition.COMMITTED) throw WalletProviderException("WUA_REPLAY")
        repository.updateBootstrapDisposition(
            attemptId,
            if (abandoned) BootstrapDisposition.ABANDONED else BootstrapDisposition.CANCELLED,
        )
    }

    @Synchronized
    fun activate(command: ActivateCommand): ActivationResult {
        val bootstrap = repository.findBootstrap(command.attemptId)
            ?: throw WalletProviderException("WUA_BOOTSTRAP_UNKNOWN")
        if (!Encoding.constantTimeEqual(
                Encoding.sha256(command.bindingSecret.toByteArray(StandardCharsets.US_ASCII)),
                hex(bootstrap.bindingDigest),
            )
        ) throw WalletProviderException("WUA_BINDING_FAILED")
        val requestDigest = command.canonicalRequestDigest()
        if (bootstrap.disposition == BootstrapDisposition.COMMITTED) {
            requireMatchingActivationRequestDigest(bootstrap.activationRequestDigest, requestDigest)
            val unit = repository.findUnit(bootstrap.unitHandle) ?: throw WalletProviderException("WUA_AMBIGUOUS_RESULT")
            return ActivationResult(
                unit.accountHandle, unit.unitHandle, unit.state, unit.sessionHandle, null, unit.sessionExpiresAt, true,
            )
        }
        if (bootstrap.disposition != BootstrapDisposition.OPEN) throw WalletProviderException("WUA_REPLAY")
        if (!clock.instant().isBefore(bootstrap.expiresAt)) throw WalletProviderException("WUA_CHALLENGE_EXPIRED")
        val webAuthn = try {
            webAuthnVerifier.verify(bootstrap, command.clientDataJson, command.attestationObject)
        } catch (error: WalletProviderException) {
            throw error
        } catch (_: RuntimeException) {
            throw WalletProviderException("WUA_WEBAUTHN_INVALID")
        }
        val evidence = deviceEvidenceVerifier.verify(command.deviceEvidence, command.deviceEvidenceSignature)
        if (evidence.unitHandle != bootstrap.unitHandle || evidence.challenge != bootstrap.deviceChallenge) {
            throw WalletProviderException("WUA_DEVICE_EVIDENCE_BINDING_FAILED")
        }
        if (evidence.keys.none { it.handle == WIA_POP_HANDLE }) throw WalletProviderException("WUA_WIA_POP_KEY_REQUIRED")
        if (evidence.keys.any { it.publicKey == webAuthn.publicKey }) {
            throw WalletProviderException("WUA_INDEPENDENT_RECOVERY_REQUIRED")
        }
        val token = secureValues.sessionToken()
        val activatedAt = clock.instant()
        val unit = UnitRecord(
            bootstrap.accountHandle,
            bootstrap.unitHandle,
            UnitState.OPERATIONAL,
            webAuthn,
            evidence.keys.associateBy { it.handle },
            secureValues.id128(),
            Encoding.sha256Hex(token.toByteArray(StandardCharsets.US_ASCII)),
            activatedAt,
            activatedAt.plus(Duration.ofMinutes(15)),
        )
        val commit = repository.commitActivation(command.attemptId, requestDigest, unit)
        val committed = commit.unit
        lifecycle?.registerActivatedUnit(committed)
        return ActivationResult(
            committed.accountHandle,
            committed.unitHandle,
            committed.state,
            committed.sessionHandle,
            token.takeIf { commit.newlyCommitted },
            committed.sessionExpiresAt,
            !commit.newlyCommitted,
        )
    }

    fun registerIssuerNonce(payload: ByteArray, timestamp: String, signature: ByteArray): IssuerNonce {
        val payloadBytes = payload.copyOf()
        val signatureBytes = signature.copyOf()
        val signedAt = timestamp.toLongOrNull()?.let(Instant::ofEpochSecond)
            ?: throw WalletProviderException("WUA_ISSUER_AUTHENTICATION_FAILED")
        if (Duration.between(signedAt, clock.instant()).abs() > Duration.ofMinutes(1)) {
            throw WalletProviderException("WUA_ISSUER_AUTHENTICATION_FAILED")
        }
        val authenticated = timestamp.toByteArray(StandardCharsets.US_ASCII) + byteArrayOf('.'.code.toByte()) + payloadBytes
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(config.issuerCallbackSecret, "HmacSHA256"))
        if (!Encoding.constantTimeEqual(mac.doFinal(authenticated), signatureBytes)) {
            throw WalletProviderException("WUA_ISSUER_AUTHENTICATION_FAILED")
        }
        val json = Json.parse(payloadBytes.toString(StandardCharsets.UTF_8)) as? JsonValue.Object
            ?: throw WalletProviderException("WUA_ISSUER_NONCE_INVALID")
        if (json.fields.keys != setOf(
                "account_handle", "issuance_kind", "issuer", "maximum_credential_valid_until", "nonce",
                "session_handle", "unit_handle",
            )
        ) throw WalletProviderException("WUA_ISSUER_NONCE_INVALID")
        val kind = runCatching { IssuanceKind.valueOf(json.string("issuance_kind")) }.getOrNull()
            ?: throw WalletProviderException("WUA_ISSUER_NONCE_INVALID")
        val issuer = json.string("issuer")
        val expectedIssuer = config.expectedIssuers[kind]
            ?: throw WalletProviderException("WUA_TARGET_ISSUER_REJECTED")
        if (issuer != expectedIssuer) throw WalletProviderException("WUA_TARGET_ISSUER_REJECTED")
        val unit = repository.findUnit(json.string("unit_handle"))
            ?: throw WalletProviderException("WUA_NONCE_BINDING_FAILED")
        val now = clock.instant()
        if (unit.accountHandle != json.string("account_handle") || unit.sessionHandle != json.string("session_handle") ||
            unit.state !in setOf(UnitState.OPERATIONAL, UnitState.VALID) || !now.isBefore(unit.sessionExpiresAt)
        ) throw WalletProviderException("WUA_NONCE_BINDING_FAILED")
        val nonce = json.string("nonce")
        if (runCatching { Encoding.decodeBase64Url(nonce).size }.getOrNull() != 32) {
            throw WalletProviderException("WUA_ISSUER_NONCE_INVALID")
        }
        val maximumValidUntil = runCatching { Instant.parse(json.string("maximum_credential_valid_until")) }.getOrNull()
            ?: throw WalletProviderException("WUA_ISSUER_NONCE_INVALID")
        if (!maximumValidUntil.isAfter(now)) throw WalletProviderException("WUA_ISSUER_NONCE_INVALID")
        val record = IssuerNonce(
            secureValues.id128(), unit.accountHandle, unit.unitHandle, unit.sessionHandle, kind, issuer, nonce,
            now, now.plus(Duration.ofMinutes(5)), maximumValidUntil,
        )
        if (!repository.saveNonce(record)) throw WalletProviderException("WUA_ISSUER_NONCE_REPLAY")
        return record
    }

    @Synchronized
    fun issue(command: IssueCommand): IssuanceResult {
        command.processId?.let { requireId(it, "WUA_PROCESS_ID_INVALID") }
        val presentedHash = Encoding.sha256(command.sessionToken.toByteArray(StandardCharsets.US_ASCII))
        val tokenHash = presentedHash.joinToString("") { "%02x".format(it) }
        val unit = repository.findUnitBySessionTokenHash(tokenHash)
            ?: throw WalletProviderException("WUA_AUTHENTICATION_FAILED")
        val now = clock.instant()
        if (!Encoding.constantTimeEqual(presentedHash, hex(unit.sessionTokenHash)) ||
            !now.isBefore(unit.sessionExpiresAt)
        ) throw WalletProviderException("WUA_AUTHENTICATION_FAILED")
        if (unit.state != UnitState.OPERATIONAL && unit.state != UnitState.VALID) {
            throw WalletProviderException("WUA_UNIT_NOT_OPERATIONAL")
        }
        lifecycle?.requireIssuanceAllowed(unit.unitHandle)
        val nonce = repository.findNonce(command.nonceReceiptId) ?: throw WalletProviderException("WUA_NONCE_UNKNOWN")
        if (nonce.consumed) throw WalletProviderException("WUA_NONCE_REPLAY")
        if (!now.isBefore(nonce.expiresAt)) throw WalletProviderException("WUA_NONCE_EXPIRED")
        val expectedIssuer = config.expectedIssuers[command.kind]
            ?: throw WalletProviderException("WUA_TARGET_ISSUER_REJECTED")
        if (nonce.accountHandle != unit.accountHandle || nonce.unitHandle != unit.unitHandle ||
            nonce.sessionHandle != unit.sessionHandle || nonce.issuanceKind != command.kind || nonce.issuer != expectedIssuer
        ) throw WalletProviderException("WUA_NONCE_BINDING_FAILED")
        val count = if (command.kind == IssuanceKind.PROOF_OF_AGE) 30 else 1
        if (command.targetKeyHandles.size != count || command.targetKeyHandles.toSet().size != count ||
            WIA_POP_HANDLE in command.targetKeyHandles
        ) throw WalletProviderException("WUA_KEY_BINDING_MISMATCH")
        val targetKeys = command.targetKeyHandles.map { handle ->
            unit.deviceKeys[handle] ?: throw WalletProviderException("WUA_KEY_BINDING_MISMATCH")
        }
        if (command.kind == IssuanceKind.PID_SD_JWT_VC && command.processId == null) {
            throw WalletProviderException("WUA_PROCESS_BINDING_FAILED")
        }
        if (command.kind != IssuanceKind.PID_SD_JWT_VC && command.processId != null) {
            throw WalletProviderException("WUA_PROCESS_BINDING_FAILED")
        }
        val processId = command.processId ?: freshProcessId()
        val existing = command.processId?.let(repository::findProcess)
        validateProcess(existing, command, nonce, now)
        val alreadyUsed = existing?.usedKeyHandles.orEmpty()
        if (targetKeys.any { it.handle in alreadyUsed }) throw WalletProviderException("WUA_KEY_REUSE")
        val statusExpiry = config.plannedTeardown.plus(Duration.ofDays(31))
        if (statusExpiry.isAfter(config.statusRootNotAfter) || statusExpiry.isBefore(now.plus(Duration.ofDays(31))) ||
            !statusExpiry.isAfter(nonce.maximumCredentialValidUntil)
        ) throw WalletProviderException("WUA_STATUS_HORIZON_INVALID")
        if (!repository.consumeNonce(nonce.receiptId)) throw WalletProviderException("WUA_NONCE_REPLAY")

        val selected = mutableSetOf<Int>()
        val wia = existing?.wia ?: issueWia(unit, now, statusExpiry, selected)
        selected += wia.status.index
        val kaStatus = allocateStatus("KA", config.kaStatusUri, statusExpiry, selected)
        val ka = issueKa(targetKeys, nonce, now, kaStatus)
        val completed = existing?.completedKinds.orEmpty() + command.kind
        val process = IssuanceProcess(
            processId, unit.accountHandle, unit.unitHandle, unit.sessionHandle, nonce.issuer, command.kind, wia,
            alreadyUsed + targetKeys.map { it.handle }, completed,
        )
        repository.saveProcess(process)
        lifecycle?.registerIssuedStatus(unit.unitHandle, wia, ka)
        return IssuanceResult(processId, wia, ka)
    }

    fun ready(): Boolean {
        val probes = listOf(
            ReadinessProbe(repositoryReadinessInFlight) { repository.ping() },
            ReadinessProbe(keyReadinessInFlight) { keys.ready() },
        )
        val results = AtomicReferenceArray<Boolean>(probes.size)
        val completed = CountDownLatch(probes.size)
        val deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(READINESS_TOTAL_TIMEOUT_MILLIS)
        val threads = probes.mapIndexed { index, probe ->
            if (!probe.inFlight.compareAndSet(false, true)) {
                results.set(index, false)
                completed.countDown()
                return@mapIndexed null
            }
            Thread.ofVirtual().name("wallet-provider-readiness-$index").unstarted {
                try {
                    results.set(index, runCatching(probe.call).getOrDefault(false))
                } finally {
                    probe.inFlight.set(false)
                    completed.countDown()
                }
            }
        }
        threads.filterNotNull().forEach(Thread::start)
        val finished = try {
            val remaining = (deadline - System.nanoTime()).coerceAtLeast(0)
            completed.await(remaining, TimeUnit.NANOSECONDS)
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            false
        }
        if (!finished) threads.filterNotNull().forEach(Thread::interrupt)
        return finished && probes.indices.all { results.get(it) == true }
    }

    fun rejectWusInvocation(): Nothing = throw WalletProviderException("WUA_WUS_DISABLED")

    private fun validateProcess(existing: IssuanceProcess?, command: IssueCommand, nonce: IssuerNonce, now: Instant) {
        if (existing == null) {
            if (command.kind == IssuanceKind.PID_SD_JWT_VC) throw WalletProviderException("WUA_PID_FORMAT_ORDER_INVALID")
            return
        }
        if (existing.accountHandle != nonce.accountHandle || existing.unitHandle != nonce.unitHandle ||
            existing.sessionHandle != nonce.sessionHandle || existing.issuer != nonce.issuer ||
            existing.wia.expiresAt <= now || existing.kind == IssuanceKind.PROOF_OF_AGE ||
            command.kind != IssuanceKind.PID_SD_JWT_VC || IssuanceKind.PID_SD_JWT_VC in existing.completedKinds
        ) throw WalletProviderException("WUA_PROCESS_REPLAY_OR_BINDING_FAILED")
    }

    private fun issueWia(
        unit: UnitRecord,
        now: Instant,
        statusExpiry: Instant,
        selected: MutableSet<Int>,
    ): IssuedWia {
        val status = allocateStatus("WIA", config.wiaStatusUri, statusExpiry, selected)
        val popKey = unit.deviceKeys.getValue(WIA_POP_HANDLE).publicKey
        val payload = Json.objectOf(
            "client_status" to Json.objectOf(
                "exp" to statusExpiry.epochSecond.toString(),
                "status" to Json.objectOf(
                    "status_list" to Json.objectOf(
                        "idx" to status.index.toString(),
                        "uri" to Json.quote(status.uri),
                    ),
                ),
            ),
            "cnf" to Json.objectOf("jwk" to popKey.canonicalJson()),
            "exp" to now.plus(Duration.ofMinutes(15)).epochSecond.toString(),
            "sub" to Json.quote(config.clientId),
            "wallet_link" to Json.quote(config.walletLink),
            "wallet_name" to Json.quote("bg-open-wallet-synthetic"),
            "wallet_solution_certification_information" to Json.quote(config.walletCertificationUri),
            "wallet_version" to Json.quote(config.walletVersion),
        )
        val compact = sign("wp-wia-signer", "oauth-client-attestation+jwt", payload)
        return IssuedWia(
            compact, Encoding.sha256Hex(compact.toByteArray(StandardCharsets.US_ASCII)), now,
            now.plus(Duration.ofMinutes(15)), status,
        )
    }

    private fun issueKa(
        targetKeys: List<DeviceKey>,
        nonce: IssuerNonce,
        now: Instant,
        status: StatusReference,
    ): IssuedKa {
        val payload = Json.objectOf(
            "attested_keys" to targetKeys.joinToString(prefix = "[", postfix = "]") { it.publicKey.canonicalJson() },
            "certification" to Json.quote(config.certificationUri),
            "exp" to now.plus(Duration.ofMinutes(15)).epochSecond.toString(),
            "iat" to now.epochSecond.toString(),
            "key_storage" to "[\"iso_18045_high\"]",
            "key_storage_status" to Json.objectOf(
                "exp" to status.expiresAt.epochSecond.toString(),
                "status" to Json.objectOf(
                    "status_list" to Json.objectOf(
                        "idx" to status.index.toString(),
                        "uri" to Json.quote(status.uri),
                    ),
                ),
            ),
            "nonce" to Json.quote(nonce.nonce),
            "user_authentication" to "[\"iso_18045_high\"]",
        )
        val compact = sign("wp-ka-signer", "key-attestation+jwt", payload)
        return IssuedKa(
            compact, Encoding.sha256Hex(compact.toByteArray(StandardCharsets.US_ASCII)), now,
            now.plus(Duration.ofMinutes(15)), status, targetKeys,
        )
    }

    private fun sign(logicalKeyId: String, type: String, payload: String): String {
        val header = Json.objectOf(
            "alg" to Json.quote("ES256"),
            "typ" to Json.quote(type),
            "x5c" to config.x5c.joinToString(prefix = "[", postfix = "]") { Json.quote(it) },
        )
        val encodedHeader = Encoding.base64Url(header.toByteArray(StandardCharsets.UTF_8))
        val encodedPayload = Encoding.base64Url(payload.toByteArray(StandardCharsets.UTF_8))
        val input = "$encodedHeader.$encodedPayload"
        val signingInput = input.toByteArray(StandardCharsets.US_ASCII)
        val signature = keys.signEs256(logicalKeyId, signingInput.copyOf()).copyOf()
        if (signature.size != 64) throw WalletProviderException("WUA_SIGNING_FAILED")
        return "$input.${Encoding.base64Url(signature)}"
    }

    private fun allocateStatus(
        kind: String,
        uri: String,
        expiresAt: Instant,
        selected: MutableSet<Int>,
    ): StatusReference {
        repeat(128) {
            val candidate = statusCandidate()
            if (candidate !in 0 until 12_288 || candidate in selected) return@repeat
            if (repository.reserveStatusIndex(kind, candidate)) {
                selected += candidate
                return StatusReference(uri, candidate, expiresAt)
            }
        }
        throw WalletProviderException("WUA_STATUS_INDEX_EXHAUSTED")
    }

    private fun requireId(value: String, code: String) {
        if (!value.matches(Regex("^[A-Za-z0-9_-]{22}$")) ||
            runCatching { Encoding.decodeBase64Url(value).size }.getOrNull() != 16
        ) throw WalletProviderException(code)
    }

    private fun Bootstrap.result(bindingSecret: String) = StartBootstrapResult(
        attemptId, bindingSecret, accountHandle, unitHandle, webauthnChallenge, deviceChallenge, expiresAt,
    )

    private fun freshProcessId(): String {
        repeat(128) {
            val candidate = secureValues.id128()
            if (repository.findProcess(candidate) == null) return candidate
        }
        throw WalletProviderException("WUA_PROCESS_ID_EXHAUSTED")
    }

    private fun hex(value: String): ByteArray = ByteArray(value.length / 2) { index ->
        value.substring(index * 2, index * 2 + 2).toInt(16).toByte()
    }

    companion object {
        const val WIA_POP_HANDLE = "wallet-instance-pop"
        internal const val READINESS_TOTAL_TIMEOUT_MILLIS = 2_500L
    }

    private data class ReadinessProbe(val inFlight: AtomicBoolean, val call: () -> Boolean)
}
