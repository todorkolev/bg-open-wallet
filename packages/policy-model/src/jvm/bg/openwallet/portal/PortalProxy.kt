package bg.openwallet.portal

import java.net.InetAddress

/** Only a directly trusted peer can supply sanitized, single-valued forwarding headers. */
internal class PortalProxy(trustedProxyCidrs: List<String>) {
    private data class Network(val address: ByteArray, val bits: Int) {
        fun contains(peer: ByteArray): Boolean {
            if (peer.size != address.size) return false
            val wholeBytes = bits / 8
            for (index in 0 until wholeBytes) {
                if (peer[index] != address[index]) return false
            }
            val mask = 0xff shl (8 - bits % 8)
            return bits % 8 == 0 || ((peer[wholeBytes].toInt() xor address[wholeBytes].toInt()) and mask) == 0
        }
    }

    private val trusted = trustedProxyCidrs.map { cidr ->
        val parts = cidr.split('/')
        require(parts.size == 2) { "trusted proxy must be specified as a CIDR" }
        val address = literal(parts[0]).address
        val bits = parts[1].toInt()
        require(bits in 1..address.size * 8) { "invalid trusted proxy prefix" }
        Network(address, bits)
    }

    data class Client(val host: String, val address: String)

    fun isTrusted(peer: InetAddress): Boolean = trusted.any { it.contains(peer.address) }

    fun client(peer: InetAddress, headers: (String) -> List<String>?): Client {
        fun single(name: String): String? = headers(name)?.let {
            require(it.size == 1 && ',' !in it.single()) { "expected one ${name} value" }
            it.single()
        }
        val host = requireNotNull(single("Host"))
        if (!isTrusted(peer)) return Client(host, peer.hostAddress)
        val scheme = single("X-Forwarded-Proto")
        require(scheme == null || scheme == "https")
        return Client(
            single("X-Forwarded-Host") ?: host,
            single("X-Forwarded-For")?.let(::literal)?.hostAddress ?: peer.hostAddress,
        )
    }

    private fun literal(value: String): InetAddress {
        require(value.isNotEmpty() && value.all { it in "0123456789abcdefABCDEF:." }) { "expected an IP literal" }
        return InetAddress.ofLiteral(value)
    }
}
