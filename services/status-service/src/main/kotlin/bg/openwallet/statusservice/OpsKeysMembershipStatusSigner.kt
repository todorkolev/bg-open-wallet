package bg.openwallet.statusservice

import bg.openwallet.infra.keys.RemoteKeyBrokerClient
import bg.openwallet.infra.keys.WorkloadSvid
import java.security.PublicKey

/** FULL membership status uses a trust-projection key and the SPIFFE-authenticated broker RPC. */
class OpsKeysMembershipStatusSigner(
    private val broker: RemoteKeyBrokerClient,
    private val svid: WorkloadSvid,
    publicKey: PublicKey,
) : ProjectionSigner {
    private val spki = publicKey.encoded.copyOf()
    override val logicalKeyId = "membership-status-signer"
    override val keyVersionId = "$logicalKeyId.${B64.encodeToString(sha256(spki))}"
    override fun publicKeySpki(): ByteArray = spki.copyOf()
    override fun leafCertificateDer(): ByteArray = throw StatusRefusal(RefusalCode.SIGNER_UNAVAILABLE)

    override fun signP1363(signingInput: ByteArray): ByteArray {
        val signature = broker.sign(svid, logicalKeyId, "DEMO_MEMBERSHIP_STATUS_LIST_SIGNING",
            "membership-status", signingInput)
        if (signature.keyVersionId != keyVersionId || !signature.publicKeySpki.contentEquals(spki)) {
            throw StatusRefusal(RefusalCode.SIGNER_UNAVAILABLE)
        }
        return derEcdsaToLowP1363(signature.signature)
    }
}
