package bg.openwallet.verifier

import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyStore
import java.security.cert.X509Certificate

/** Loads the run-provisioned synthetic RP access credential in both demo runners. */
internal fun loadSyntheticPidRpAccess(file: Path): OnlineRequestCredentials {
    val password = charArrayOf()
    val store = KeyStore.getInstance("PKCS12")
    Files.newInputStream(file).use { store.load(it, password) }
    return syntheticPidRpAccess(store.getEntry("rp-access", KeyStore.PasswordProtection(password)) as KeyStore.PrivateKeyEntry)
}

internal fun syntheticPidRpAccess(entry: KeyStore.PrivateKeyEntry): OnlineRequestCredentials {
    val chain = entry.certificateChain
    require(chain.size == 2)
    val leaf = chain[0] as X509Certificate
    val root = chain[1] as X509Certificate
    val leafDer = leaf.encoded
    val rpId = "rp-syn-egov-login"
    val binding = ProjectionBinding(rpId, "urn:bgow:synthetic:service:egov-login", "$rpId-v1",
        "SYNTHETIC_EGOV_ACCOUNT_LOGIN", "$rpId-policy-v1", ACTIVE_ROUTE_POLICIES.getValue("ONLINE_OPENID4VP").claims,
        sha256Hex(leafDer), sha256Hex(leaf.publicKey.encoded))
    val key = entry.privateKey.encoded
    val signer = try {
        LocalEs256Signer.fromPkcs8(key, leaf.publicKey)
    } finally {
        key.fill(0)
    }
    return OnlineRequestCredentials(leafDer, listOf(leafDer), root.encoded, signer, binding)
}
