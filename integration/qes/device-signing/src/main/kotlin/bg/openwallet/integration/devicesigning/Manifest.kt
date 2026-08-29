package bg.openwallet.integration.devicesigning

import bg.openwallet.androidwallet.AdmissionProfile
import bg.openwallet.androidwallet.KeyLane
import bg.openwallet.androidwallet.KeyLaneManifest

internal enum class DeviceSigningLane { PHYSICAL_DEVICE, SYNTHETIC_ADAPTER }

internal data class SignedDeviceSigningManifest(
    val signatureVerified: Boolean,
    val profileId: String,
    val releaseProfileId: String,
    val executionOverlay: String,
    val activeLocalProfileManifestDigest: String,
    val trustBootstrapDigest: String,
    val initialTrustProjectionDigest: String,
    val deviceSigningLanes: List<DeviceSigningLane>,
)

internal data class AdmittedDeviceSigningManifest(
    val lane: DeviceSigningLane,
    val bindingDigest: String,
    val androidManifest: KeyLaneManifest,
)

internal object ManifestAdmission {
    fun admit(manifest: SignedDeviceSigningManifest): AdmittedDeviceSigningManifest {
        require(manifest.signatureVerified) { "MANIFEST_SIGNATURE_REJECTED" }
        require(manifest.profileId == DeviceSigningCanon.PROFILE_ID) { "MANIFEST_PROFILE_REJECTED" }
        require(manifest.releaseProfileId == DeviceSigningCanon.RELEASE_PROFILE_ID) { "MANIFEST_RELEASE_PROFILE_REJECTED" }
        require(manifest.executionOverlay == DeviceSigningCanon.EXECUTION_OVERLAY) { "MANIFEST_OVERLAY_REJECTED" }
        require(manifest.activeLocalProfileManifestDigest == DeviceSigningCanon.ACTIVE_LOCAL_PROFILE_MANIFEST_DIGEST) { "MANIFEST_LOCAL_PROFILE_DIGEST_REJECTED" }
        require(manifest.trustBootstrapDigest == DeviceSigningCanon.TRUST_BOOTSTRAP_DIGEST) { "MANIFEST_BOOTSTRAP_DIGEST_REJECTED" }
        require(manifest.initialTrustProjectionDigest == DeviceSigningCanon.INITIAL_TRUST_PROJECTION_DIGEST) { "MANIFEST_INITIAL_PROJECTION_DIGEST_REJECTED" }
        require(manifest.deviceSigningLanes.size == 1) { "MANIFEST_EXACTLY_ONE_LANE_REJECTED" }
        val lane = manifest.deviceSigningLanes.single()
        val encoded = jcsObject(
            "active_local_profile_manifest_digest" to jcsString(manifest.activeLocalProfileManifestDigest),
            "device_signing_lane" to jcsString(lane.name),
            "execution_overlay" to jcsString(manifest.executionOverlay),
            "initial_trust_projection_digest" to jcsString(manifest.initialTrustProjectionDigest),
            "profile_id" to jcsString(manifest.profileId),
            "release_profile_id" to jcsString(manifest.releaseProfileId),
            "trust_bootstrap_digest" to jcsString(manifest.trustBootstrapDigest),
        )
        val androidLane = when (lane) {
            DeviceSigningLane.PHYSICAL_DEVICE -> KeyLane.PHYSICAL_ANDROID
            DeviceSigningLane.SYNTHETIC_ADAPTER -> KeyLane.SYNTHETIC_TEST
        }
        return AdmittedDeviceSigningManifest(
            lane,
            sha256Hex(encoded),
            KeyLaneManifest(true, listOf(androidLane), AdmissionProfile.SYNTHETIC),
        )
    }

    fun requireUnchanged(admitted: AdmittedDeviceSigningManifest, runtime: SignedDeviceSigningManifest) {
        val current = admit(runtime)
        require(current.bindingDigest == admitted.bindingDigest && current.lane == admitted.lane) {
            "LANE_RUNTIME_SWAP_REJECTED"
        }
    }
}
