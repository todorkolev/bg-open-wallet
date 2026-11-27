package bg.openwallet.walletprovider

import java.time.Clock
import java.time.Duration
import java.time.Instant

internal const val FULL_EXECUTION_OVERLAY = "SYNTHETIC_FULL_V1"
internal const val SELFCARE_RP_ID = "selfcare.bg-open-wallet.test"
internal const val SELFCARE_ORIGIN = "https://selfcare.bg-open-wallet.test"

internal class SelfCareRejected(val code: String) : RuntimeException(code)

internal class FullSelfCare(
    private val repository: WalletRepository,
    private val lifecycle: WalletLifecycleService,
    private val clock: Clock,
    private val secureValues: SecureValues,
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
        val target: Target,
        val csrf: String,
        val expiresAt: Instant,
        var pendingAction: PendingAction? = null,
    )
    private enum class Action { HOLD, REVOKE }
    private data class PendingAction(val challenge: LifecycleChallengeResult, val action: Action)
    private data class Login(val challenge: LifecycleChallengeResult, val target: Target, val source: String)

    private val enrollments = mutableMapOf<String, Enrollment>()
    private val enrollmentSourceAttempts = mutableMapOf<String, List<Instant>>()
    private val logins = mutableMapOf<String, Login>()
    private val sessions = mutableMapOf<String, Session>()
    private val assertionVerifier = WebAuthnLifecycleAssertionVerifier(clock, SELFCARE_RP_ID, SELFCARE_ORIGIN)
    private val registrationVerifier = WebAuthnVerifier(clock, SELFCARE_RP_ID, SELFCARE_ORIGIN)

    @Synchronized
    fun handle(path: String, request: JsonValue.Object, source: String, authorization: String?, csrf: String?): String =
        when (path) {
            "enrollment/start" -> beginEnrollment(request, source)
            "enrollment/complete", "enrollment/cancel" -> finishEnrollment(request, source, csrf, path.endsWith("/cancel"))
            "auth/start" -> beginLogin(request, source)
            "auth/complete" -> finishLogin(request, source)
            "units" -> units(requireSession(authorization, csrf))
            "lifecycle/start" -> beginAction(requireSession(authorization, csrf), request, source)
            "lifecycle/complete" -> finishAction(requireSession(authorization, csrf), request, source)
            else -> error("unknown self-care operation")
        }

    private fun beginEnrollment(request: JsonValue.Object, source: String): String {
        val now = clock.instant()
        enrollments.values.removeIf { !now.isBefore(it.expiresAt) }
        val windowStart = now.minus(Duration.ofMinutes(15))
        enrollmentSourceAttempts.entries.removeIf { it.value.last().isBefore(windowStart) }
        val attempts = enrollmentSourceAttempts[source].orEmpty().filter { it.isAfter(windowStart) }
        if (attempts.size >= 20) throw SelfCareRejected("SOURCE_RATE_LIMITED")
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
            bootstrap.disposition != BootstrapDisposition.OPEN || !now.isBefore(bootstrap.expiresAt) ||
            repository.findRecoveryEnrollment(attempt) != null
        ) throw SelfCareRejected("ENROLLMENT_REFUSED")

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
                )
                registered.copy(signCount = count)
            }
        } catch (_: RuntimeException) {
            throw SelfCareRejected("ENROLLMENT_REFUSED")
        }
        if (!repository.saveRecoveryEnrollment(enrollment.attempt, credential, now)) {
            throw SelfCareRejected("ENROLLMENT_REFUSED")
        }
        return Json.objectOf("state" to Json.quote("ENROLLED"))
    }

    private fun beginLogin(request: JsonValue.Object, source: String): String {
        purgeExpired()
        val account = request.string("accountReference")
        if (!isOpaqueId(account)) throw SelfCareRejected("ASSERTION_REJECTED")
        // Unknown and not-yet-activated accounts receive the same challenge envelope.
        val target = Target(account, lifecycle.selfCareUnit(account) ?: secureValues.id128())
        val challenge = newAssertionChallenge(target, source)
        logins[challenge.challenge] = Login(challenge, target, source)
        return challenge.json()
    }

    private fun finishLogin(request: JsonValue.Object, source: String): String {
        val challenge = request.string("challenge")
        val login = logins[challenge]?.takeIf { it.source == source } ?: throw SelfCareRejected("ASSERTION_REJECTED")
        logins.remove(challenge)
        requireFresh(login.challenge)
        val assertion = assertion(request, login.target, login.challenge, source)
        authenticate { lifecycle.confirmSelfCareAssertion(assertion) }
        val token = secureValues.sessionToken()
        val csrf = secureValues.sessionToken()
        val expiresAt = clock.instant().plus(Duration.ofMinutes(15))
        sessions[token] = Session(login.target, csrf, expiresAt)
        return Json.objectOf(
            "sessionId" to Json.quote(token),
            "csrfToken" to Json.quote(csrf),
            "expiresAt" to expiresAt.toEpochMilli().toString(),
        )
    }

    private fun units(session: Session): String {
        val state = lifecycle.selfCareState(session.target.account, session.target.unit)
            ?: throw SelfCareRejected("SESSION_REJECTED")
        return Json.objectOf("unitReference" to Json.quote(session.target.unit), "state" to Json.quote(state))
    }

    private fun beginAction(session: Session, request: JsonValue.Object, source: String): String {
        val action = Action.valueOf(request.string("action"))
        val challenge = newAssertionChallenge(session.target, source)
        session.pendingAction = PendingAction(challenge, action)
        return challenge.json()
    }

    private fun finishAction(session: Session, request: JsonValue.Object, source: String): String {
        val pending = session.pendingAction?.takeIf { it.challenge.challenge == request.string("challenge") }
            ?: throw SelfCareRejected("ASSERTION_REJECTED")
        session.pendingAction = null
        requireFresh(pending.challenge)
        val assertion = assertion(request, session.target, pending.challenge, source)
        val state = authenticate {
            when (pending.action) {
                Action.HOLD -> {
                    lifecycle.applyUserRequestedHold(UserHoldCommand(assertion.requestId, assertion))
                    "HELD"
                }
                Action.REVOKE -> {
                    val binding = Encoding.sha256Hex("selfcare-revoke:${assertion.requestId}:${assertion.unitHandle}".toByteArray())
                    val result = lifecycle.terminalize(TerminalCommand(assertion.requestId, assertion, binding))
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
        logins.values.removeIf { !now.isBefore(it.challenge.expiresAt) }
        sessions.values.removeIf { !now.isBefore(it.expiresAt) }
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
