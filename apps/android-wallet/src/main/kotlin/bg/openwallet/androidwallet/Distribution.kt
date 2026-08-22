package bg.openwallet.androidwallet

import java.nio.charset.StandardCharsets

object RunScopedIdentity {
    private val applicationPattern = Regex("^bg\\.openwallet\\.synthetic\\.r[0-9a-f]{32}\\.wallet$")

    fun applicationId(runIdBase64Url: String): String {
        val decoded = Encoding.decodeBase64Url(runIdBase64Url, "run_id")
        require(decoded.size == 16) { "run_id must decode to exactly 16 octets" }
        return "bg.openwallet.synthetic.r${Encoding.lowercaseHex(decoded)}.wallet"
    }

    fun requireApplicationId(value: String) {
        require(applicationPattern.matches(value)) { "application ID is not exact run-scoped Android wallet identity" }
    }
}

data class AndroidArtifactFacts(
    val artifactId: String,
    val artifactFamilyId: String,
    val channel: String,
    val mediaType: String,
    val signatureScheme: String,
    val signerIdentity: String,
    val digest: String,
    val storedBytesDigestVerified: Boolean,
    val sbomVerified: Boolean,
    val provenanceVerified: Boolean,
    val nativeSignatureVerified: Boolean,
)

data class DistributionRequest(
    val runIdBase64Url: String,
    val applicationId: String,
    val installedApplicationId: String?,
    val manifestSignatureVerified: Boolean,
    val manifestFresh: Boolean,
    val manifestChainVerified: Boolean,
    val artifactSetDigestVerified: Boolean,
    val artifactRowCount: Int,
    val artifactFamilyCount: Int,
    val artifact: AndroidArtifactFacts,
    val expectedArtifactDigest: String,
    val version: String,
    val minimumVersion: String,
    val blockedVersions: List<String>,
    val compatibleRollbackVersions: List<String>,
    val rollbackRequested: Boolean,
    val rollbackOriginBundleVerified: Boolean,
    val signerContinuousWithInstalled: Boolean,
    val installChannel: String,
)

data class DistributionAdmission(
    val applicationId: String,
    val artifactDigest: String,
    val version: String,
    val channel: String,
)

object DistributionPolicy {
    private const val MANAGER_ADB = "MANAGER_ADB"
    private const val APK_SIGNER = "android-synthetic-apk-signer"

    /** Consumes policy only. Installation remains in the manager-owned adb harness. */
    fun admit(request: DistributionRequest): DistributionAdmission {
        val expectedApplicationId = RunScopedIdentity.applicationId(request.runIdBase64Url)
        require(request.applicationId == expectedApplicationId) { "application ID/run mismatch" }
        request.installedApplicationId?.let {
            require(it == expectedApplicationId) { "cross-run in-place upgrade or rollback is prohibited" }
        }
        require(request.manifestSignatureVerified && request.manifestFresh && request.manifestChainVerified) {
            "unsigned, stale or invalid manifest"
        }
        require(request.artifactSetDigestVerified && request.artifactRowCount == 21 && request.artifactFamilyCount == 20) {
            "artifact set mismatch"
        }
        val artifact = request.artifact
        require(
            artifact.artifactId == "android-wallet-apk" &&
                artifact.artifactFamilyId == "android-wallet" &&
                artifact.channel == "ADB" &&
                artifact.mediaType == "application/vnd.android.package-archive" &&
                artifact.signatureScheme == "ANDROID_APK_V2_OR_V3_SYNTHETIC" &&
                artifact.signerIdentity == APK_SIGNER,
        ) { "Android wallet artifact template or signer mismatch" }
        require(
            artifact.storedBytesDigestVerified && artifact.sbomVerified && artifact.provenanceVerified &&
                artifact.nativeSignatureVerified,
        ) { "artifact verification evidence incomplete" }
        require(Regex("^[0-9a-f]{64}$").matches(request.expectedArtifactDigest)) { "expected digest is not lowercase SHA-256" }
        require(artifact.digest == request.expectedArtifactDigest) { "artifact digest mismatch" }
        require(request.installChannel == MANAGER_ADB) { "store or self-update channel is prohibited" }
        require(request.signerContinuousWithInstalled) { "APK signer continuity failed" }

        val version = ReleaseVersion.parse(request.version)
        val minimum = ReleaseVersion.parse(request.minimumVersion)
        val blocked = request.blockedVersions.map(ReleaseVersion::parse)
        val compatible = request.compatibleRollbackVersions.map(ReleaseVersion::parse)
        require(blocked.distinct().size == blocked.size && blocked == blocked.sorted()) { "blocked versions are not canonical unique order" }
        require(compatible.distinct().size == compatible.size && compatible == compatible.sorted()) {
            "compatible rollback versions are not canonical unique order"
        }
        require(version >= minimum && version !in blocked) { "version is blocked or below minimum" }
        if (request.rollbackRequested) {
            require(version in compatible && request.rollbackOriginBundleVerified) { "rollback is not explicitly compatible and verified" }
        } else {
            require(version !in compatible) { "current install cannot select rollback-only version" }
        }
        return DistributionAdmission(expectedApplicationId, artifact.digest, request.version, MANAGER_ADB)
    }
}

private data class ReleaseVersion(val major: Int, val minor: Int, val patch: Int) : Comparable<ReleaseVersion> {
    override fun compareTo(other: ReleaseVersion): Int =
        compareValuesBy(this, other, ReleaseVersion::major, ReleaseVersion::minor, ReleaseVersion::patch)

    companion object {
        fun parse(value: String): ReleaseVersion {
            require(Regex("^(0|[1-9][0-9]{0,2})\\.(0|[1-9][0-9]{0,2})\\.(0|[1-9][0-9]{0,2})$").matches(value)) {
                "release version is not canonical"
            }
            val values = value.split('.').map(String::toInt)
            require(values.all { it <= 999 }) { "release version component exceeds 999" }
            return ReleaseVersion(values[0], values[1], values[2])
        }
    }
}

fun deterministicRunId(bytes: ByteArray): String {
    require(bytes.size == 16)
    return java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
}

fun asciiSha256(value: String): String = Encoding.lowercaseHex(Encoding.sha256(value.toByteArray(StandardCharsets.US_ASCII)))
