package bg.openwallet.wallet

import bg.openwallet.androidwallet.ProximityReaderAccessPolicy
import bg.openwallet.androidwallet.WalletOwnedMdocEngagement
import bg.openwallet.wallet.proximity.MdocDeviceRequestParser
import bg.openwallet.wallet.proximity.ParsedMdocDeviceRequest
import java.security.cert.X509Certificate
import java.time.Instant

internal fun answerTestSessionEstablishment(
    engagement: WalletOwnedMdocEngagement,
    sessionEstablishment: ByteArray,
    trustedReaderRoots: List<X509Certificate>,
    readerAccessPolicy: ProximityReaderAccessPolicy? = null,
    now: Instant = Instant.now(),
    buildDeviceResponse: (ByteArray, ParsedMdocDeviceRequest) -> ByteArray,
): ByteArray = engagement.openIncomingSessionEstablishment(sessionEstablishment, null).use { incoming ->
    val transcript = incoming.session.sessionTranscript.copyOf()
    try {
        val request = MdocDeviceRequestParser.parse(
            incoming.deviceRequest,
            transcript,
            trustedReaderRoots,
            now = now,
            readerAccessPolicy = readerAccessPolicy,
        )
        val response = buildDeviceResponse(transcript, request)
        try {
            incoming.session.encryptDeviceResponse(response).encoded
        } finally {
            response.fill(0)
        }
    } finally {
        transcript.fill(0)
    }
}
