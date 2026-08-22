package bg.openwallet.androidwallet

import java.nio.charset.StandardCharsets

data class VerifiedTransportRoot(
    val der: ByteArray,
    val expectedSha256: String,
    val bootstrapVerified: Boolean,
    val releaseBindingVerified: Boolean,
)

data class NetworkConfigCandidate(
    val applicationId: String,
    val authorities: List<String>,
    val transportRootDer: ByteArray,
    val expectedTransportRootSha256: String,
    val anchorSources: List<String>,
    val cleartextPermitted: Boolean,
    val includeSubdomains: Boolean,
    val debugOverrides: Boolean,
    val userStoreTrusted: Boolean,
    val generatedXml: ByteArray,
)

object NetworkSecurityConfigPolicy {
    val exactAuthorities = listOf(
        "assisted.age-check.rp.bg-open-wallet.test",
        "assisted.egov-login.rp.bg-open-wallet.test",
        "attest.bg-open-wallet.test",
        "build.bg-open-wallet.test",
        "certification.bg-open-wallet.test",
        "dpa.bg-open-wallet.test",
        "egov-login.rp.bg-open-wallet.test",
        "incident.bg-open-wallet.test",
        "mailbox.bg-open-wallet.test",
        "pid.bg-open-wallet.test",
        "report.age-check.rp.bg-open-wallet.test",
        "report.egov-login.rp.bg-open-wallet.test",
        "rights.age-check.rp.bg-open-wallet.test",
        "rights.bg-open-wallet.test",
        "rights.egov-login.rp.bg-open-wallet.test",
        "selfcare.bg-open-wallet.test",
        "status.bg-open-wallet.test",
        "support.age-check.rp.bg-open-wallet.test",
        "support.bg-open-wallet.test",
        "support.egov-login.rp.bg-open-wallet.test",
        "trust.bg-open-wallet.test",
        "updates.bg-open-wallet.test",
        "wallet-provider.bg-open-wallet.test",
        "wallet.bg-open-wallet.test",
    )
    private val exactAnchorSources = listOf("@raw/synthetic_transport_root")

    fun generate(applicationId: String, root: VerifiedTransportRoot): NetworkConfigCandidate {
        RunScopedIdentity.requireApplicationId(applicationId)
        require(root.bootstrapVerified && root.releaseBindingVerified) { "transport root is not bootstrap/release verified" }
        require(root.der.isNotEmpty()) { "transport root DER is empty" }
        require(Regex("^[0-9a-f]{64}$").matches(root.expectedSha256)) { "transport root digest is not lowercase SHA-256" }
        require(Encoding.lowercaseHex(Encoding.sha256(root.der)) == root.expectedSha256) { "transport root DER digest mismatch" }
        val xml = buildString {
            append("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n")
            append("<network-security-config><domain-config cleartextTrafficPermitted=\"false\">")
            exactAuthorities.forEach { append("<domain includeSubdomains=\"false\">").append(it).append("</domain>") }
            append("<trust-anchors><certificates src=\"@raw/synthetic_transport_root\"/></trust-anchors>")
            append("</domain-config></network-security-config>\n")
        }.toByteArray(StandardCharsets.UTF_8)
        return NetworkConfigCandidate(
            applicationId,
            exactAuthorities,
            root.der.copyOf(),
            root.expectedSha256,
            exactAnchorSources,
            cleartextPermitted = false,
            includeSubdomains = false,
            debugOverrides = false,
            userStoreTrusted = false,
            generatedXml = xml,
        ).also(::validate)
    }

    fun validate(candidate: NetworkConfigCandidate) {
        RunScopedIdentity.requireApplicationId(candidate.applicationId)
        require(candidate.authorities == exactAuthorities) { "network authority scope is not exact" }
        require(candidate.authorities.distinct().size == exactAuthorities.size) { "network authority scope contains duplicates" }
        require(candidate.anchorSources == exactAnchorSources) { "additional, system or wrong anchor source" }
        require(!candidate.cleartextPermitted && !candidate.includeSubdomains) { "cleartext or wider domain scope is prohibited" }
        require(!candidate.debugOverrides && !candidate.userStoreTrusted) { "debug or user-store trust override is prohibited" }
        require(Regex("^[0-9a-f]{64}$").matches(candidate.expectedTransportRootSha256)) { "invalid root digest" }
        require(Encoding.lowercaseHex(Encoding.sha256(candidate.transportRootDer)) == candidate.expectedTransportRootSha256) {
            "wrong transport root DER"
        }
        val regenerated = generateXml(candidate.authorities)
        require(candidate.generatedXml.contentEquals(regenerated)) { "network security XML is not exact" }
    }

    fun validateForApplication(candidate: NetworkConfigCandidate, applicationId: String) {
        validate(candidate)
        require(candidate.applicationId == applicationId) { "network config accepted under another application ID" }
    }

    private fun generateXml(authorities: List<String>): ByteArray = buildString {
        append("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n")
        append("<network-security-config><domain-config cleartextTrafficPermitted=\"false\">")
        authorities.forEach { append("<domain includeSubdomains=\"false\">").append(it).append("</domain>") }
        append("<trust-anchors><certificates src=\"@raw/synthetic_transport_root\"/></trust-anchors>")
        append("</domain-config></network-security-config>\n")
    }.toByteArray(StandardCharsets.UTF_8)
}
