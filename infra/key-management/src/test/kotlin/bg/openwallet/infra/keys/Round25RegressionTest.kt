package bg.openwallet.infra.keys

import java.nio.file.Path

/**
 * Cross-Zone #9: Witness Ed25519 PKCS#11 mechanism selection (`BGOW_HSM_EDDSA_MECHANISM`) and
 * `C_GetMechanismList` auto-detection for AWS CloudHSM Client SDK 5 (`CKM_CLOUDHSM_EDDSA = 0x80001057`).
 */
internal fun testRound25CloudHsmEdDsaMechanismResolution() {
    val ckmEddsa = 0x00001057L
    val ckmCloudHsmEddsa = 0x80001057L
    check(SoftHsmToken.CKM_CLOUDHSM_EDDSA == ckmCloudHsmEddsa) {
        "CKM_CLOUDHSM_EDDSA must be 0x80001057L, got 0x${SoftHsmToken.CKM_CLOUDHSM_EDDSA.toString(16)}"
    }

    val softDefault = SoftHsmToken.ModuleSelection.resolve(emptyMap(), "witness-audit")
    check(softDefault.edDsaMechanism() == SoftHsmToken.EdDsaMechanism.AUTO)
    check(
        SoftHsmToken.resolveEdDsaMechanism(softDefault.edDsaMechanism(), softDefault.library(), longArrayOf(ckmEddsa)) ==
            ckmEddsa,
    ) { "SoftHSM AUTO must select standard CKM_EDDSA" }
    check(
        SoftHsmToken.resolveEdDsaMechanism(softDefault.edDsaMechanism(), softDefault.library(), null) == ckmEddsa,
    ) { "SoftHSM AUTO fallback without mechanism list must default to CKM_EDDSA" }

    // Explicit CKM_CLOUDHSM_EDDSA overrides mechanism list and library path.
    val explicitCloud = SoftHsmToken.ModuleSelection.resolve(
        mapOf("BGOW_HSM_EDDSA_MECHANISM" to "CKM_CLOUDHSM_EDDSA"),
        "witness-audit",
    )
    check(explicitCloud.edDsaMechanism() == SoftHsmToken.EdDsaMechanism.CKM_CLOUDHSM_EDDSA)
    check(
        SoftHsmToken.resolveEdDsaMechanism(explicitCloud.edDsaMechanism(), softDefault.library(), longArrayOf(ckmEddsa)) ==
            ckmCloudHsmEddsa,
    ) { "explicit CKM_CLOUDHSM_EDDSA must return 0x80001057L" }

    // Explicit CKM_EDDSA overrides CloudHSM library path.
    val cloudPath = Path.of("/opt/cloudhsm/lib/libcloudhsm_pkcs11.so")
    val explicitStd = SoftHsmToken.ModuleSelection.resolve(
        mapOf("BGOW_HSM_EDDSA_MECHANISM" to "CKM_EDDSA"),
        "witness-audit",
    )
    check(explicitStd.edDsaMechanism() == SoftHsmToken.EdDsaMechanism.CKM_EDDSA)
    check(
        SoftHsmToken.resolveEdDsaMechanism(explicitStd.edDsaMechanism(), cloudPath, longArrayOf(ckmCloudHsmEddsa)) ==
            ckmEddsa,
    ) { "explicit CKM_EDDSA must return 0x00001057L" }

    // AUTO with C_GetMechanismList reporting only CKM_CLOUDHSM_EDDSA selects CKM_CLOUDHSM_EDDSA.
    check(
        SoftHsmToken.resolveEdDsaMechanism(
            SoftHsmToken.EdDsaMechanism.AUTO,
            Path.of("/opt/hsm/lib/libCryptoki2_64.so"),
            longArrayOf(0x00001041L, ckmCloudHsmEddsa),
        ) == ckmCloudHsmEddsa,
    ) { "AUTO must pick CKM_CLOUDHSM_EDDSA when reported by C_GetMechanismList" }

    // AUTO with CloudHSM library path and unavailable mechanism list falls back to CKM_CLOUDHSM_EDDSA.
    check(
        SoftHsmToken.resolveEdDsaMechanism(SoftHsmToken.EdDsaMechanism.AUTO, cloudPath, null) == ckmCloudHsmEddsa,
    ) { "AUTO on CloudHSM module must fall back to CKM_CLOUDHSM_EDDSA" }

    // Invalid BGOW_HSM_EDDSA_MECHANISM fails closed.
    val bad = runCatching {
        SoftHsmToken.ModuleSelection.resolve(
            mapOf("BGOW_HSM_EDDSA_MECHANISM" to "CKM_UNKNOWN_EDDSA"),
            "witness-audit",
        )
    }.exceptionOrNull()
    check(bad is SecurityException) { "invalid BGOW_HSM_EDDSA_MECHANISM must fail closed with SecurityException, got $bad" }
}
