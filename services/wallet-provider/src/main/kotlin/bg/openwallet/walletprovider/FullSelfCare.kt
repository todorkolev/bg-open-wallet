package bg.openwallet.walletprovider

import java.security.GeneralSecurityException
import java.time.Clock
import java.time.Duration
import java.time.Instant

internal const val FULL_EXECUTION_OVERLAY = "SYNTHETIC_FULL_V1"
internal const val SELFCARE_RP_ID = "selfcare.bg-open-wallet.test"
internal const val SELFCARE_ORIGIN = "https://$SELFCARE_RP_ID"
internal const val SELFCARE_SESSION_SECONDS = 900L

internal fun configuredSelfCareHost(environment: Map<String, String>): String {
    val production = environment["BGOW_ENVIRONMENT"]?.trim()?.lowercase() in setOf("prod", "production")
    val host = environment["BGOW_SELFCARE_HOST"]
    require(host != null || !production) { "BGOW_SELFCARE_HOST is required in production" }
    return requireSelfCareHost(host ?: SELFCARE_RP_ID)
}

internal fun requireSelfCareHost(host: String): String {
    val labels = host.split('.')
    require(host.length <= 253 && labels.size >= 2 && labels.all(SELFCARE_DNS_LABEL::matches) &&
        labels.last().any { it in 'a'..'z' }) { "BGOW_SELFCARE_HOST must be a lowercase DNS hostname" }
    return host
}

private val SELFCARE_DNS_LABEL = Regex("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")

internal class SelfCareRejected(val code: String) : RuntimeException(code)

internal class FullSelfCare(
    private val repository: WalletRepository,
    private val lifecycle: WalletLifecycleService,
    private val clock: Clock,
    private val secureValues: SecureValues,
    private val rightsIntake: RightsIntakeQueues,
    private val additionalAndroidOrigins: Set<String> = emptySet(),
    private val allowedAndroidPackages: Set<String> = emptySet(),
    rpId: String = SELFCARE_RP_ID,
) {
    private data class Target(val account: String, val unit: String)
    private data class Enrollment(
        val attempt: String,
        val target: Target,
        val source: String,
        val csrf: String,
        val confirmation: String,
        val expiresAt: Instant,
    )
    private data class Session(
        val account: String,
        val csrf: String,
        val expiresAt: Instant,
        var pendingAction: PendingAction? = null,
        var pendingActivation: PendingActivation? = null,
    )
    private enum class Action { HOLD, REVOKE }
    private data class PendingAction(val challenge: LifecycleChallengeResult, val action: Action, val target: Target)
    private data class PendingActivation(val challenge: LifecycleChallengeResult, val target: Target, val bootstrap: Bootstrap)
    private data class Login(val challenge: LifecycleChallengeResult, val target: Target, val source: String)

    private val enrollments = mutableMapOf<String, Enrollment>()
    private val enrollmentSourceAttempts = mutableMapOf<String, List<Instant>>()
    private val rightsSourceAttempts = mutableMapOf<String, List<Instant>>()
    private val logins = mutableMapOf<String, Login>()
    private val sessions = mutableMapOf<String, Session>()
    private val assertionVerifier = WebAuthnLifecycleAssertionVerifier(
        clock, rpId, "https://$rpId", additionalAndroidOrigins, allowedAndroidPackages,
    )
    private val registrationVerifier = WebAuthnVerifier(
        clock, rpId, "https://$rpId", additionalAndroidOrigins, allowedAndroidPackages,
    )

    @Synchronized
    fun handle(path: String, request: JsonValue.Object, source: String, authorization: String?, csrf: String?): String =
        when (path) {
            "enrollment/start" -> beginEnrollment(request, source)
            "enrollment/complete", "enrollment/cancel" -> finishEnrollment(request, source, csrf, path.endsWith("/cancel"))
            "auth/start" -> beginLogin(request, source)
            "auth/cancel" -> {
                consumeLogin(request, source)
                """{"state":"CANCELLED"}"""
            }
            "auth/complete" -> finishLogin(request, source, authorization)
            "rights" -> acceptRights(request.string("controller"), source)
            "units" -> units(requireSession(authorization, csrf))
            "migration/guidance" -> {
                requireSession(authorization, csrf)
                migrationGuidance(request)
            }
            "logout" -> {
                requireSession(authorization, csrf)
                sessions.remove(authorization?.substringAfter("Bearer "))
                Json.objectOf("state" to Json.quote("SIGNED_OUT"))
            }
            "activation/start" -> beginAdditionalActivation(requireSession(authorization, csrf), request, source)
            "activation/complete" -> finishAdditionalActivation(requireSession(authorization, csrf), request, source)
            "lifecycle/start" -> beginAction(requireSession(authorization, csrf), request, source)
            "lifecycle/complete" -> finishAction(requireSession(authorization, csrf), request, source)
            else -> error("unknown self-care operation")
        }

    private fun acceptRights(controller: String, source: String): String {
        if (!rightsIntake.accepts(controller)) throw SelfCareRejected("RIGHTS_CONTROLLER_REJECTED")
        val now = clock.instant()
        val windowStart = now.minus(Duration.ofMinutes(15))
        rightsSourceAttempts.entries.removeIf { !it.value.last().isAfter(windowStart) }
        if (rightsSourceAttempts.size >= MAX_TRACKED_SOURCES && source !in rightsSourceAttempts) {
            throw SelfCareRejected("SOURCE_RATE_LIMITED")
        }
        val attempts = rightsSourceAttempts[source].orEmpty().filter { it.isAfter(windowStart) }
        if (attempts.size >= 20) throw SelfCareRejected("SOURCE_RATE_LIMITED")
        val receipt = secureValues.sessionToken()
        rightsIntake.enqueue(controller, receipt, now)
        rightsSourceAttempts[source] = attempts + now
        return Json.objectOf(
            "controller" to Json.quote(controller),
            "receipt" to Json.quote(receipt),
            "state" to Json.quote("intake"),
        )
    }

    private fun beginEnrollment(request: JsonValue.Object, source: String): String {
        val now = clock.instant()
        enrollments.values.removeIf { !now.isBefore(it.expiresAt) }
        val windowStart = now.minus(Duration.ofMinutes(15))
        enrollmentSourceAttempts.entries.removeIf { it.value.last().isBefore(windowStart) }
        if (enrollmentSourceAttempts.size >= MAX_TRACKED_SOURCES && source !in enrollmentSourceAttempts) {
            throw SelfCareRejected("SOURCE_RATE_LIMITED")
        }
        val attempts = enrollmentSourceAttempts[source].orEmpty().filter { it.isAfter(windowStart) }
        if (attempts.size >= 20) throw SelfCareRejected("SOURCE_RATE_LIMITED")
        if (enrollments.size >= MAX_PENDING_ENROLLMENTS) throw SelfCareRejected("SOURCE_RATE_LIMITED")
        enrollmentSourceAttempts[source] = attempts + now

        val attempt = request.string("attemptId")
        val account = request.string("accountReference")
        val secret = request.string("bindingSecret")
        val bootstrap = repository.findBootstrap(attempt)
        if (bootstrap == null || bootstrap.accountHandle != account ||
            !Encoding.constantTimeEqual(
                Encoding.sha256Hex(secret.toByteArray(Charsets.US_ASCII)).toByteArray(),
                bootstrap.bindingDigest.toByteArray(),
            ) ||
            bootstrap.additionalUnit || bootstrap.disposition != BootstrapDisposition.OPEN || !now.isBefore(bootstrap.expiresAt)
        ) throw SelfCareRejected("ENROLLMENT_REFUSED")
        if (repository.findRecoveryEnrollment(attempt) != null) return Json.objectOf("state" to Json.quote("ENROLLED"))

        val challenge = secureValues.challenge256()
        val csrf = secureValues.sessionToken()
        val confirmation = secureValues.challenge256()
        val expiresAt = minOf(now.plus(Duration.ofMinutes(5)), bootstrap.expiresAt)
        enrollments.entries.removeIf { it.value.attempt == attempt }
        enrollments[challenge] = Enrollment(attempt, Target(account, bootstrap.unitHandle), source, csrf, confirmation, expiresAt)
        return Json.objectOf(
            "challenge" to Json.quote(challenge),
            "confirmation" to Json.quote(confirmation),
            "csrfToken" to Json.quote(csrf),
            "expiresAt" to expiresAt.toEpochMilli().toString(),
        )
    }

    private fun finishEnrollment(request: JsonValue.Object, source: String, csrf: String?, cancel: Boolean): String {
        val challenge = request.string("challenge")
        val enrollment = enrollments[challenge] ?: throw SelfCareRejected("ENROLLMENT_REFUSED")
        if (enrollment.source != source || !tokenMatches(enrollment.csrf, csrf)) throw SelfCareRejected("ENROLLMENT_REFUSED")
        enrollments.remove(challenge)
        val now = clock.instant()
        if (!now.isBefore(enrollment.expiresAt)) throw SelfCareRejected("ENROLLMENT_EXPIRED")
        if (request.string("accountReference") != enrollment.target.account ||
            request.string("attemptId") != enrollment.attempt
        ) throw SelfCareRejected("ENROLLMENT_REFUSED")
        if (cancel) return Json.objectOf("state" to Json.quote("CANCELLED"))

        val credential = try {
            registrationVerifier.verifyRegistration(
                challenge, enrollment.expiresAt,
                request.bytes("clientDataJSON"), request.bytes("attestationObject"), 1..1023,
                allowBrowserExtension = true,
            ).let { registered ->
                if (registered.credentialId != request.string("credentialId") ||
                    registered.credentialId != request.string("confirmationCredentialId")
                ) throw SelfCareRejected("ENROLLMENT_REFUSED")
                // With attestation none, the follow-up signed assertion proves possession and UV.
                val proof = LifecycleChallenge(
                    enrollment.attempt, enrollment.confirmation, enrollment.target.account, enrollment.target.unit, source, enrollment.expiresAt,
                )
                val count = assertionVerifier.verify(
                    proof, registered, request.bytes("confirmationClientDataJSON"),
                    request.bytes("confirmationAuthenticatorData"), request.bytes("confirmationSignature"),
                    allowBrowserExtension = true,
                    requiredOrigin = registered.origin,
                )
                registered.copy(signCount = count)
            }
        } catch (_: RuntimeException) {
            throw SelfCareRejected("ENROLLMENT_REFUSED")
        } catch (_: GeneralSecurityException) {
            throw SelfCareRejected("ENROLLMENT_REFUSED")
        }
        if (!repository.saveRecoveryEnrollment(enrollment.attempt, credential, now)) {
            throw SelfCareRejected("ENROLLMENT_REFUSED")
        }
        return Json.objectOf("state" to Json.quote("ENROLLED"))
    }

    private fun beginLogin(request: JsonValue.Object, source: String): String {
        purgeExpired()
        if (logins.size >= MAX_PENDING_LOGINS) throw SelfCareRejected("SOURCE_RATE_LIMITED")
        val account = request.string("accountReference")
        if (!isOpaqueId(account)) throw SelfCareRejected("ASSERTION_REJECTED")
        // Unknown and not-yet-activated accounts receive the same challenge envelope.
        val target = Target(account, lifecycle.selfCareUnit(account) ?: secureValues.id128())
        val challenge = newAssertionChallenge(target, source)
        logins[challenge.challenge] = Login(challenge, target, source)
        return challenge.json()
    }

    private fun consumeLogin(request: JsonValue.Object, source: String): Login {
        val challenge = request.string("challenge")
        val login = logins[challenge]?.takeIf { it.source == source } ?: throw SelfCareRejected("ASSERTION_REJECTED")
        logins.remove(challenge)
        requireFresh(login.challenge)
        return login
    }

    private fun finishLogin(request: JsonValue.Object, source: String, authorization: String?): String {
        val login = consumeLogin(request, source)
        val assertion = assertion(request, login.target, login.challenge, source)
        authenticate { lifecycle.confirmSelfCareAssertion(assertion) }
        sessions.remove(authorization?.takeIf { it.startsWith("Bearer ") }?.substringAfter("Bearer "))
        purgeExpired()
        if (sessions.size >= MAX_ACTIVE_SESSIONS) throw SelfCareRejected("SOURCE_RATE_LIMITED")
        val token = secureValues.sessionToken()
        val csrf = secureValues.sessionToken()
        val expiresAt = clock.instant().plusSeconds(SELFCARE_SESSION_SECONDS)
        sessions[token] = Session(login.target.account, csrf, expiresAt)
        return Json.objectOf(
            "sessionId" to Json.quote(token),
            "csrfToken" to Json.quote(csrf),
            "expiresAt" to expiresAt.toEpochMilli().toString(),
        )
    }

    private fun units(session: Session): String = Json.objectOf(
        "units" to lifecycle.selfCareUnits(session.account).entries.joinToString(",", "[", "]") { (reference, state) ->
            Json.objectOf("unitReference" to Json.quote(reference), "state" to Json.quote(state))
        },
    )

    private fun beginAdditionalActivation(session: Session, request: JsonValue.Object, source: String): String {
        session.pendingActivation = null
        val bootstrap = repository.findBootstrap(request.string("attemptId")) ?: throw SelfCareRejected("ENROLLMENT_REFUSED")
        val binding = Encoding.sha256Hex(request.string("bindingSecret").toByteArray(Charsets.US_ASCII))
        if (!tokenMatches(bootstrap.bindingDigest, binding) || bootstrap.disposition != BootstrapDisposition.OPEN ||
            (bootstrap.additionalUnit && bootstrap.accountHandle != session.account) ||
            repository.findRecoveryEnrollment(bootstrap.attemptId) != null
        ) throw SelfCareRejected("ENROLLMENT_REFUSED")
        if (!clock.instant().isBefore(bootstrap.expiresAt)) throw SelfCareRejected("ENROLLMENT_EXPIRED")
        val target = Target(
            session.account, lifecycle.selfCareUnit(session.account) ?: throw SelfCareRejected("SESSION_REJECTED"),
        )
        val issued = newAssertionChallenge(target, source)
        val challenge = issued.copy(expiresAt = minOf(issued.expiresAt, bootstrap.expiresAt, session.expiresAt))
        session.pendingActivation = PendingActivation(challenge, target, bootstrap)
        return challenge.json()
    }

    private fun finishAdditionalActivation(session: Session, request: JsonValue.Object, source: String): String {
        val pending = session.pendingActivation?.takeIf { it.challenge.challenge == request.string("challenge") }
            ?: throw SelfCareRejected("ASSERTION_REJECTED")
        session.pendingActivation = null
        requireFresh(pending.challenge)
        authenticate { lifecycle.confirmSelfCareAssertion(assertion(request, pending.target, pending.challenge, source)) }
        if (!repository.linkAdditionalBootstrap(pending.bootstrap.attemptId, session.account, clock.instant())) {
            throw SelfCareRejected("ENROLLMENT_REFUSED")
        }
        return Json.objectOf(
            "state" to Json.quote("ACTIVATION_APPROVED"), "unitReference" to Json.quote(pending.bootstrap.unitHandle),
        )
    }

    private fun beginAction(session: Session, request: JsonValue.Object, source: String): String {
        val action = Action.valueOf(request.string("action"))
        val inventory = lifecycle.selfCareUnits(session.account)
        val unit = if ("unitReference" in request.fields) request.string("unitReference")
        else inventory.keys.singleOrNull() ?: throw SelfCareRejected("UNIT_REFERENCE_REQUIRED")
        val state = inventory[unit] ?: throw SelfCareRejected("UNIT_REFERENCE_REJECTED")
        if (state == "REVOKED") throw SelfCareRejected("UNIT_TERMINAL")
        val target = Target(session.account, unit)
        val challenge = newAssertionChallenge(target, source)
        session.pendingAction = PendingAction(challenge, action, target)
        return challenge.json()
    }

    private fun finishAction(session: Session, request: JsonValue.Object, source: String): String {
        val pending = session.pendingAction?.takeIf { it.challenge.challenge == request.string("challenge") }
            ?: throw SelfCareRejected("ASSERTION_REJECTED")
        session.pendingAction = null
        requireFresh(pending.challenge)
        val assertion = assertion(request, pending.target, pending.challenge, source)
        val state = authenticate {
            when (pending.action) {
                Action.HOLD -> {
                    lifecycle.applyUserRequestedHold(UserHoldCommand(assertion.requestId, assertion), accountScoped = true)
                    "HELD"
                }
                Action.REVOKE -> {
                    val binding = Encoding.sha256Hex("selfcare-revoke:${assertion.requestId}:${assertion.unitHandle}".toByteArray())
                    val result = lifecycle.terminalize(TerminalCommand(assertion.requestId, assertion, binding), accountScoped = true)
                    if (result.state == UnitState.REVOKED) "REVOKED" else "PENDING"
                }
            }
        }
        return Json.objectOf("state" to Json.quote(state), "receipt" to Json.quote(assertion.requestId))
    }

    private fun requireFresh(challenge: LifecycleChallengeResult) {
        if (!clock.instant().isBefore(challenge.expiresAt)) throw SelfCareRejected("CHALLENGE_EXPIRED")
    }

    private fun requireSession(authorization: String?, csrf: String?): Session {
        val token = authorization?.takeIf { it.startsWith("Bearer ") }?.substringAfter("Bearer ")
            ?: throw SelfCareRejected("SESSION_REJECTED")
        val session = sessions[token] ?: throw SelfCareRejected("SESSION_REJECTED")
        if (!clock.instant().isBefore(session.expiresAt)) {
            sessions.remove(token)
            throw SelfCareRejected("SESSION_EXPIRED")
        }
        if (!tokenMatches(session.csrf, csrf)) throw SelfCareRejected("CSRF_REJECTED")
        return session
    }

    private fun purgeExpired() {
        val now = clock.instant()
        enrollments.values.removeIf { !now.isBefore(it.expiresAt) }
        logins.values.removeIf { !now.isBefore(it.challenge.expiresAt) }
        sessions.values.removeIf { !now.isBefore(it.expiresAt) }
    }

    private companion object {
        const val MAX_TRACKED_SOURCES = 4096
        const val MAX_PENDING_ENROLLMENTS = 2048
        const val MAX_PENDING_LOGINS = 4096
        const val MAX_ACTIVE_SESSIONS = 4096
    }

    private fun newAssertionChallenge(target: Target, source: String) = try {
        lifecycle.issueChallenge(target.account, target.unit, source)
    } catch (_: LifecycleRejected) {
        throw SelfCareRejected("SOURCE_RATE_LIMITED")
    }

    private fun assertion(request: JsonValue.Object, target: Target, challenge: LifecycleChallengeResult, source: String) =
        HolderAssertion(
            secureValues.id128(), target.unit, target.account, request.string("credentialId"), challenge.challengeId, source,
            request.bytes("clientDataJSON"), request.bytes("authenticatorData"), request.bytes("signature"),
        )

    private fun <T> authenticate(block: () -> T): T = try {
        block()
    } catch (error: LifecycleRejected) {
        if (error.reason == LifecycleRejection.UNIT_TERMINAL) throw SelfCareRejected("UNIT_TERMINAL")
        throw SelfCareRejected("ASSERTION_REJECTED")
    }

    private fun isOpaqueId(value: String): Boolean =
        value.length == 22 && runCatching { Encoding.decodeBase64Url(value).size == 16 }.getOrDefault(false)

    private fun tokenMatches(expected: String, token: String?) =
        token != null && Encoding.constantTimeEqual(expected.toByteArray(), token.toByteArray())

    private fun JsonValue.Object.bytes(field: String) = Encoding.decodeBase64Url(string(field))

    private fun LifecycleChallengeResult.json() = Json.objectOf(
        "challenge" to Json.quote(challenge),
        "expiresAt" to expiresAt.toEpochMilli().toString(),
    )
}
