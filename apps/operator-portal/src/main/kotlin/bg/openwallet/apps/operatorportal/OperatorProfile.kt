package bg.openwallet.apps.operatorportal

import bg.openwallet.apps.operatorportal.OperatorRole.*
import java.net.URI
import java.net.URLEncoder
import java.nio.charset.StandardCharsets.UTF_8
import java.security.SecureRandom
import java.util.Base64

internal const val SESSION_TTL = 900L
internal const val MFA_MAX_AGE = 300L
internal const val MFA_ACR = "urn:bg-open-wallet:synthetic:phishing-resistant"
internal const val MAX_SAFE_INTEGER = 9_007_199_254_740_991L

internal enum class OperatorRole { MAKER, CHECKER, KEY_CUSTODIAN, AUDITOR, REGISTRAR }

internal enum class OperatorModule(val id: String, val hostLabel: String, val permission: String, vararg val actions: String) {
    AUDIT("audit", "audit", "audit.read"),
    RP("rp-registrar", "rp-registrar", "rp.lifecycle", "REGISTER_RP", "SUSPEND_RP", "REINSTATE_RP", "APPROVE_CHANGE"),
    PROVIDER("provider-registrar", "provider-registrar", "provider.lifecycle", "REGISTER_PROVIDER", "PUBLISH_SNAPSHOT", "APPROVE_CHANGE"),
    INCIDENT("incident", "incident-review", "incident.review", "TRIAGE", "CONTAIN", "REQUEST_REVOCATION_NOTICE", "APPROVE_CHANGE"),
    APPROVAL("approval", "approval", "privileged.approval", "REQUEST_RELEASE", "REQUEST_CATALOGUE_CHANGE", "REQUEST_KEY_ACTION", "APPROVE_CHANGE");

    fun allows(roles: Set<OperatorRole>): Boolean =
        when {
            AUDITOR in roles -> this == AUDIT && roles.size == 1
            this == AUDIT || MAKER in roles && CHECKER in roles -> false
            KEY_CUSTODIAN in roles -> this == APPROVAL && roles.size == 1
            this in setOf(RP, PROVIDER) -> REGISTRAR in roles && (MAKER in roles || CHECKER in roles)
            else -> roles.size == 1 && (MAKER in roles || CHECKER in roles)
        }

    fun allowsAction(action: String, roles: Set<OperatorRole>): Boolean =
        action in actions && (if (action == "APPROVE_CHANGE") OperatorRole.CHECKER else OperatorRole.MAKER) in roles

    fun extraFields(action: String): List<String> = when {
        action == "REGISTER_PROVIDER" -> listOf("category")
        action == "PUBLISH_SNAPSHOT" || this == APPROVAL && action != "APPROVE_CHANGE" ->
            listOf("digest", "purpose", "expiresAt")
        else -> emptyList()
    }
}

internal class OperatorConfig(
    val module: OperatorModule,
    origin: String = "https://${module.hostLabel}.operator.bg-open-wallet.test",
) {
    private val originUri = httpsEndpoint(origin)
    init {
        require(originUri.rawPath.isEmpty() || originUri.rawPath == "/") { "Operator origin must not have a path" }
    }

    val authority = originUri.host.lowercase() + if (originUri.port == -1 || originUri.port == 443) "" else ":${originUri.port}"
    val origin = "https://$authority"
    val audience = "app-operator-${module.id}"
    val scope = "operator:${module.id}"
    val page = "/modules/${module.id}"
    val auth = "/auth/${module.id}"
    val api = "/api/modules/${module.id}"
    val cookie = "__Host-operator-${module.id}"
    val transactionCookie = "$cookie-login"
}

internal class OperatorRefusal(val code: String, val status: Int = 403) : RuntimeException(code)

internal fun httpsEndpoint(value: String): URI = URI(value).also {
    require(it.scheme == "https" && it.host != null && it.rawUserInfo == null &&
        it.rawQuery == null && it.rawFragment == null && it.port in -1..65535 && it.port != 0
    ) { "An HTTPS endpoint without credentials, query or fragment is required" }
}

internal fun formEncoding(fields: Map<String, String>): String = fields.entries.joinToString("&") { (key, value) ->
    "${URLEncoder.encode(key, UTF_8)}=${URLEncoder.encode(value, UTF_8)}"
}

private val secureRandom = SecureRandom()
private val base64Url = Base64.getUrlEncoder().withoutPadding()
private val base64UrlDecoder = Base64.getUrlDecoder()
internal val opaqueCredential = Regex("[A-Za-z0-9_-]{43}")

internal fun randomCredential(): String = encodeBase64Url(ByteArray(32).also(secureRandom::nextBytes))
internal fun encodeBase64Url(bytes: ByteArray): String = base64Url.encodeToString(bytes)

internal fun decodeBase64Url(value: String): ByteArray {
    require(value.isNotEmpty() && value.all { it in 'a'..'z' || it in 'A'..'Z' || it in '0'..'9' || it == '-' || it == '_' })
    return base64UrlDecoder.decode(value).also { require(encodeBase64Url(it) == value) }
}
