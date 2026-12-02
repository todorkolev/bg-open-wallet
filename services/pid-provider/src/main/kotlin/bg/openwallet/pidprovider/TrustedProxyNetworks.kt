package bg.openwallet.pidprovider

import java.net.InetAddress

/**
 * Directly connected peers allowed to supply a single sanitized `X-Forwarded-For` value. Mirrors the
 * CIDR semantics of the portal ingress proxy policy (`bg.openwallet.portal.PortalProxy`): every entry is
 * an IP literal with an explicit, non-zero prefix. The legacy single-address setting is accepted as a
 * host-length prefix so existing `BGOW_PID_TRUSTED_PROXY_IP` deployments keep their exact behaviour.
 */
internal class TrustedProxyNetworks private constructor(private val networks: List<Network>) {
    private data class Network(val address: ByteArray, val bits: Int) {
        fun contains(peer: ByteArray): Boolean {
            if (peer.size != address.size) return false
            val wholeBytes = bits / 8
            for (index in 0 until wholeBytes) {
                if (peer[index] != address[index]) return false
            }
            if (bits % 8 == 0) return true
            val mask = (0xff shl (8 - bits % 8)) and 0xff
            return ((peer[wholeBytes].toInt() xor address[wholeBytes].toInt()) and mask) == 0
        }
    }

    val isEmpty: Boolean get() = networks.isEmpty()

    fun trusts(peer: InetAddress?): Boolean = peer != null && networks.any { it.contains(peer.address) }

    companion object {
        fun parse(cidrs: String, legacyIp: String = ""): TrustedProxyNetworks {
            val fromCidrs = cidrs.split(',').map(String::trim).filter(String::isNotEmpty).map { cidr ->
                val parts = cidr.split('/')
                require(parts.size == 2) { "trusted proxy must be specified as a CIDR" }
                val address = literal(parts[0]).address
                val bits = parts[1].takeIf { it.isNotEmpty() && it.all(Char::isDigit) && it.length <= 3 }?.toInt()
                    ?: throw IllegalArgumentException("invalid trusted proxy prefix")
                require(bits in 1..address.size * 8) { "invalid trusted proxy prefix" }
                Network(address, bits)
            }
            val fromLegacy = legacyIp.trim().takeIf(String::isNotEmpty)?.let { ip ->
                val address = literal(ip).address
                Network(address, address.size * 8)
            }
            return TrustedProxyNetworks(fromCidrs + listOfNotNull(fromLegacy))
        }

        private fun literal(value: String): InetAddress {
            require(value.isNotEmpty() && value.all { it in "0123456789abcdefABCDEF:." }) { "expected an IP literal" }
            return InetAddress.ofLiteral(value)
        }
    }
}
