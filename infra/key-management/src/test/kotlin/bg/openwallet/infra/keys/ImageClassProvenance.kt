package bg.openwallet.infra.keys

import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest

/**
 * The live drives execute the production classes of the shipped broker image (`/opt/bgow/classes`), never classes
 * built by another pipeline from the same source. Refuses unless the broker classes load from there, then prints the
 * digest of the whole class tree, so a result names the exact bytes it executed. The drives also read the JVM's
 * class-load log and recompute the digest from the image itself (image_classes.py).
 */
internal fun requireImageProductionClasses(root: String = "/opt/bgow/classes") {
    val expected = Path.of(root).toRealPath()
    for (type in listOf(Pkcs11KeyBroker::class.java, TemporalRunState::class.java, GenesisJws::class.java,
        TimeAnchorJws::class.java, BrokerRpcServer::class.java, RemoteKeyBrokerClient::class.java,
        KeyCatalogue::class.java, SoftHsmToken::class.java)) {
        val location = Path.of(type.protectionDomain.codeSource.location.toURI()).toRealPath()
        check(location == expected) { "${type.name} loaded from $location, not from the shipped image classes" }
    }
    val digest = MessageDigest.getInstance("SHA-256")
    // Sorted relative paths, each with the SHA-256 of its bytes: the drives recompute exactly this from the image.
    val relative = Files.walk(expected).use { paths ->
        paths.filter(Files::isRegularFile).map { expected.relativize(it).toString() }.toList()
    }.sorted()
    for (path in relative) {
        digest.update(path.toByteArray(Charsets.UTF_8))
        digest.update(0)
        digest.update(MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(expected.resolve(path))))
    }
    println("IMAGE_PRODUCTION_CLASSES_SHA256=" + digest.digest().joinToString("") { "%02x".format(it.toInt() and 0xff) })
}
