package bg.openwallet.infra.keys

import java.math.BigInteger
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.time.Duration
import java.time.Instant

private val certificateRepository: Path = Path.of("/workspace")

/** The six RP registry-fixture strings of verifier-request-signer (BGOW-001.86 supplies the real ones). */
internal val RP_BINDING_FIXTURE = listOf("rp-syn-egov-login", "urn:bgow:synthetic:service:egov-login",
    "egov-login-online", "IDENTITY_LOGIN", "2026-10", "ab".repeat(32))

internal fun p256(): KeyPair = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }
    .generateKeyPair()

internal fun runSerial(random: SecureRandom = SecureRandom()): BigInteger {
    var serial: BigInteger
    do serial = BigInteger(128, random) while (serial.bitLength() < 120)
    return serial
}

/** NON_LIVE_CONTRACT_ONLY: the seventeen planned certificates over controlled software keys, never a live result. */
internal class ControlledChain(val horizon: RunHorizon, val keys: Map<String, KeyPair>) {
    val tbs: Map<String, ByteArray> = RunCertificatePlan.rows.associate { row ->
        row.subject to RunCertificatePlan.tbs(row, horizon, spki(row.issuer), spki(row.subject), runSerial(),
            if (row.subject == RunCertificatePlan.RP_LEAF) RP_BINDING_FIXTURE else emptyList())
    }
    val certificates: Map<String, ByteArray> = tbs.mapValues { (subject, tbs) -> sign(subject, tbs) }
    fun spki(subject: String): ByteArray = keys.getValue(subject).public.encoded
    fun issuer(subject: String): String = requireNotNull(RunCertificatePlan.row(subject)).issuer
    fun sign(subject: String, tbs: ByteArray, signer: KeyPair = keys.getValue(issuer(subject))): ByteArray =
        RunCertificatePlan.certificate(tbs, Signature.getInstance("SHA256withECDSA").run {
            initSign(signer.private); update(tbs); sign()
        })
}

internal fun controlledChain(horizon: RunHorizon): ControlledChain =
    ControlledChain(horizon, RunCertificatePlan.rows.associate { it.subject to p256() })

private fun certificateHorizon() = Instant.parse("2030-01-01T00:00:00Z").let {
    RunHorizon("onboarding-synthetic-v1", "SYNTHETIC_E2E_V1", "run-certificate-contract", it,
        it.plusSeconds(600), it.plusSeconds(600).plus(Duration.ofDays(5)))
}

/** A DER tree for one-property edits of a planned TBS: constructed tags hold children, primitives their bytes. */
internal class Tlv(val tag: Int, var body: ByteArray, val children: MutableList<Tlv>?) {
    operator fun get(index: Int): Tlv = children!![index]
    fun encode(): ByteArray = Der.tag(tag, children?.fold(ByteArray(0)) { bytes, child -> bytes + child.encode() } ?: body)
    /** The extension with [oid] of a TBS tree, as (Extension node, its decoded extnValue). */
    fun extension(oid: String): Tlv = this[7][0].children!!.single { it[0].encode().contentEquals(Der.oid(oid)) }
    fun editValue(oid: String, edit: (Tlv) -> Unit) {
        val node = extension(oid)
        val value = parse(node.children!!.last().body).also(edit)
        node.children.last().body = value.encode()
    }

    companion object {
        fun parse(bytes: ByteArray): Tlv = parseAll(bytes).single()
        fun parseAll(bytes: ByteArray): MutableList<Tlv> {
            val out = mutableListOf<Tlv>()
            var offset = 0
            while (offset < bytes.size) {
                val tag = bytes[offset].toInt() and 0xff
                val first = bytes[offset + 1].toInt() and 0xff
                val header = if (first < 0x80) 2 else 2 + (first and 0x7f)
                val length = if (first < 0x80) first else (0 until (first and 0x7f))
                    .fold(0) { value, i -> (value shl 8) or (bytes[offset + 2 + i].toInt() and 0xff) }
                val body = bytes.copyOfRange(offset + header, offset + header + length)
                out += Tlv(tag, body, if (tag and 0x20 != 0) parseAll(body) else null)
                offset += header + length
            }
            return out
        }
    }
}

internal fun editTbs(tbs: ByteArray, edit: (Tlv) -> Unit): ByteArray = Tlv.parse(tbs).also(edit).encode()

private fun utc(at: Instant): Tlv = Tlv(0x17, java.time.format.DateTimeFormatter.ofPattern("yyMMddHHmmss'Z'")
    .withZone(java.time.ZoneOffset.UTC).format(at).toByteArray(Charsets.US_ASCII), null)

private fun commonName(node: Tlv, edit: (String) -> String) {
    val value = node[0][0][1]
    value.body = edit(value.body.toString(Charsets.UTF_8)).toByteArray(Charsets.UTF_8)
}

private fun changeLast(bytes: ByteArray): ByteArray = bytes.copyOf().also { it[it.lastIndex] = (it.last().toInt() xor 1).toByte() }

private fun changeString(oid: String, index: Int, value: (String) -> String): (Tlv) -> Unit = { tbs ->
    tbs.editValue(oid) { sequence -> sequence[index].body = value(sequence[index].body.toString(Charsets.UTF_8)).toByteArray() }
}

/**
 * Each AC 3 TBS element of [subject] changed once (names, validity, SPKI, version, algorithm, every extension's value,
 * criticality and presence, duplicate or unknown extension, serial width and encoding, trailing byte, length forms and,
 * for the RP leaf, every registry string): the broker must refuse each of them and sign the unmutated TBS.
 */
internal fun intentMutations(subject: String, tbs: ByteArray, otherSpki: ByteArray, horizon: RunHorizon): List<Pair<String, ByteArray>> {
    val row = requireNotNull(RunCertificatePlan.row(subject))
    val out = mutableListOf<Pair<String, ByteArray>>()
    fun edit(label: String, change: (Tlv) -> Unit) { out += label to editTbs(tbs, change) }
    edit("version 1") { it[0][0].body = byteArrayOf(1) }
    edit("negative serial") { it[1].body = byteArrayOf(0x80.toByte()) + ByteArray(15) { 1 } }
    edit("narrow serial") { it[1].body = BigInteger.ONE.shiftLeft(62).toByteArray() }
    edit("wide serial") { it[1].body = byteArrayOf(0x01) + ByteArray(16) { 7 } }
    edit("non-minimal serial") { it[1].body = byteArrayOf(0) + it[1].body }
    edit("algorithm") { it[2][0].body = Der.oid("1.2.840.10045.4.3.3").copyOfRange(2, 10) }
    edit("issuer name") { commonName(it[3]) { name -> name + "x" } }
    edit("subject name") { commonName(it[5]) { name -> name + "x" } }
    edit("notBefore") { it[4].children!![0] = utc(horizon.runStart.plusSeconds(1)) }
    edit("notAfter") { it[4].children!![1] = utc(row.notAfter(horizon).plusSeconds(1)) }
    edit("generalized notBefore") { it[4].children!![0] = Tlv(0x18, "${horizon.runStart.toString().filter(Char::isDigit)}Z".toByteArray(), null) }
    edit("subject SPKI") { it.children!![6] = Tlv.parse(otherSpki) }
    for (extension in Tlv.parse(tbs)[7][0].children!!) {
        val oid = extension[0].encode()
        fun target(tree: Tlv) = tree[7][0].children!!.single { it[0].encode().contentEquals(oid) }
        val name = "extension " + java.util.HexFormat.of().formatHex(oid)
        // The registry strings at the end of the RP leaf binding are free values: change a fixed one there instead.
        edit("$name value") { tree ->
            if (oid.contentEquals(Der.oid("1.3.6.1.4.1.55555.24.2"))) changeString("1.3.6.1.4.1.55555.24.2", 0) { v -> v + "x" }(tree)
            else target(tree).children!!.last().body = changeLast(target(tree).children!!.last().body)
        }
        edit("$name criticality") {
            val node = target(it).children!!
            if (node.size == 3) node.removeAt(1) else node.add(1, Tlv(0x01, byteArrayOf(0xff.toByte()), null))
        }
        edit("$name absent") { tree -> tree[7][0].children!!.remove(target(tree)) }
        edit("$name duplicated") { tree -> tree[7][0].children!!.add(Tlv.parse(target(tree).encode())) }
    }
    edit("unknown non-critical extension") { it[7][0].children!!.add(Tlv.parse(Der.sequence(Der.oid("1.2.3.4"), Der.octet(byteArrayOf(5, 0))))) }
    edit("unknown critical extension") {
        it[7][0].children!!.add(Tlv.parse(Der.sequence(Der.oid("1.2.3.4"), Der.bool(true), Der.octet(byteArrayOf(5, 0)))))
    }
    check(tbs[1] == 0x82.toByte()) { "a planned TBS has a two-octet length" }
    out += "trailing byte" to tbs + 0
    out += "non-minimal outer length" to byteArrayOf(0x30, 0x83.toByte(), 0) + tbs.copyOfRange(2, tbs.size)
    out += "indefinite outer length" to byteArrayOf(0x30, 0x80.toByte()) + tbs.copyOfRange(4, tbs.size) + byteArrayOf(0, 0)
    if (subject == RunCertificatePlan.RP_LEAF) {
        // Strings 2 to 6 are free values; the first is also the name suffix, so changing it only in the extension is not.
        edit("rp id only in extension") { changeString("1.3.6.1.4.1.55555.24.2", 5) { value -> value + "x" }(it) }
        edit("overlong registry string") { changeString("1.3.6.1.4.1.55555.24.2", 6) { value -> value + "x".repeat(300) }(it) }
        edit("non-printable registry string") { changeString("1.3.6.1.4.1.55555.24.2", 7) { value -> value + "\u0001" }(it) }
        edit("non-hex attribute digest") { changeString("1.3.6.1.4.1.55555.24.2", 10) { value -> value.uppercase() }(it) }
        edit("leaf key version") { changeString("1.3.6.1.4.1.55555.24.2", 4) { value -> value + "x" }(it) }
        edit("rp id only in name") { commonName(it[5]) { name -> name.dropLast(1) + "x" } }
    }
    if (subject == "rp-access-ca") edit("root binding teardown") {
        changeString("1.3.6.1.4.1.55555.24.1", 4) { horizon.expiresAt.plusSeconds(1).toString() }(it)
    }
    return out
}

/** AC 3/AC 8 (NON_LIVE_CONTRACT_ONLY): the typed intent of every planned subject; one changed element is never signed. */
internal fun testRunCertificateIntent() {
    val horizon = certificateHorizon()
    val chain = controlledChain(horizon)
    val other = p256().public.encoded
    var refused = 0
    for (row in RunCertificatePlan.rows) {
        val tbs = chain.tbs.getValue(row.subject)
        val serial = RunCertificatePlan.requireIntent(row, horizon, chain.spki(row.issuer), chain.spki(row.subject), tbs)
        check(serial.bitLength() in 120..128) { "unmutated ${row.subject} intent" }
        for ((label, mutated) in intentMutations(row.subject, tbs, other, horizon)) {
            check(!mutated.contentEquals(tbs)) { "${row.subject} $label is not a mutation" }
            check(runCatching { RunCertificatePlan.requireIntent(row, horizon, chain.spki(row.issuer),
                chain.spki(row.subject), mutated) }.isFailure) { "${row.subject} $label was accepted" }
            refused++
        }
        // The intent of one subject is never another's: a valid TBS of the wrong row, issuer key or horizon is refused.
        check(runCatching { RunCertificatePlan.requireIntent(row, horizon, other, chain.spki(row.subject), tbs) }.isFailure)
        check(runCatching { RunCertificatePlan.requireIntent(row, horizon.copy(runStart = horizon.runStart.plusSeconds(1)),
            chain.spki(row.issuer), chain.spki(row.subject), tbs) }.isFailure)
    }
    check(runCatching { RunCertificatePlan.requireIntent(RunCertificatePlan.row("wp-ka-signer")!!, horizon,
        chain.spki("wp-wua-root-ca"), chain.spki("wp-wia-signer"), chain.tbs.getValue("wp-wia-signer")) }.isFailure)
    check(RunCertificatePlan.rows.size == 17 && RunCertificatePlan.rows.count { it.root } == 7 &&
        RunCertificatePlan.rows.map { it.subject }.toSet().size == 17 &&
        RunCertificatePlan.rows.none { it.subject in setOf("spire-upstream-ca", "transport-tls-root-ca") || it.issuer in
            setOf("spire-upstream-ca", "transport-tls-root-ca") }) { "plan subjects" }
    // The manager entry builds the same seventeen TBS from op 18 SPKI files and the six registry lines, and no key.
    val directory = Files.createTempDirectory("bgow-run-certificates-")
    try {
        val spkis = Files.createDirectory(directory.resolve("spki"))
        val out = Files.createDirectory(directory.resolve("tbs"))
        chain.keys.forEach { (id, key) -> Files.write(spkis.resolve("$id.spki"), key.public.encoded) }
        Files.write(directory.resolve("rp-binding.txt"), RP_BINDING_FIXTURE)
        writeRunCertificateTbs(horizon, spkis, RP_BINDING_FIXTURE, out)
        val built = RunCertificatePlan.rows.map { row ->
            RunCertificatePlan.requireIntent(row, horizon, chain.spki(row.issuer), chain.spki(row.subject),
                Files.readAllBytes(out.resolve("${row.subject}.tbs")))
        }
        check(built.toSet().size == 17 && Files.list(out).use { it.count() } == 17L) { "builder serials or outputs" }
    } finally { directory.toFile().deleteRecursively() }
    println("NON_LIVE_CONTRACT_ONLY run certificate intent: 17 rows accepted, $refused one-element mutations refused")
}

/**
 * AC 7 (NON_LIVE_CONTRACT_ONLY): the independent oracle accepts the controlled-key chain and the nine-root set and refuses
 * each one-property change of an otherwise valid, correctly re-signed certificate for exactly that property.
 */
internal fun testRunCertificateOracle() {
    val horizon = certificateHorizon()
    val chain = controlledChain(horizon)
    val oracle = CanonCertificateOracle(certificateRepository)
    val spkis = chain.keys.mapValues { it.value.public.encoded }
    val spire = TransportRootCustody(horizon.runStart, horizon.expiresAt).root.certificateDer()
    val transport = TransportRootCustody(horizon.runStart, horizon.expiresAt).root.certificateDer()
    fun oracleCheck(certificates: Map<String, ByteArray>, extra: List<ByteArray> = listOf(spire, transport)) =
        oracle.check(horizon.profileId, horizon.runId, horizon.runStart, horizon.expiresAt, certificates, spkis,
            RP_BINDING_FIXTURE, extra)
    oracleCheck(chain.certificates)
    val spareKey = p256()
    val negatives = listOf<Triple<String, String, (Tlv) -> Unit>>(
        Triple("rp-access-ca", "extensions") { it.extension("2.5.29.15").children!!.removeAt(1) },
        Triple("wp-ka-signer", "extensions") { it[7][0].children!!.add(Tlv.parse(Der.sequence(Der.oid("1.2.3.4"), Der.octet(byteArrayOf(5, 0))))) },
        Triple("status-root-ca", "notBefore") { it[4].children!![0] = utc(horizon.runStart.plusSeconds(1)) },
        Triple("status-root-ca", "notAfter") { it[4].children!![1] = utc(horizon.expiresAt.plus(Duration.ofDays(31)).minusSeconds(1)) },
        Triple("pid-mdoc-iaca", "interval") { it[4].children!![1] = utc(horizon.runStart.plus(Duration.ofDays(62))) },
        Triple("wp-ka-signer", "notAfter") { it[4].children!![1] = utc(horizon.expiresAt.plusSeconds(1)) },
        Triple("pid-sd-jwt-signer", "subject name") { commonName(it[5]) { name -> name + "x" } },
        Triple("pid-sd-jwt-signer", "issuer name") { commonName(it[3]) { name -> name + "x" } },
        Triple("ka-status-signer", "SPKI") { it.children!![6] = Tlv.parse(spareKey.public.encoded) },
        Triple("poa-mdoc-iaca", "pathlen") { it.editValue("2.5.29.19") { value -> value[1].body = byteArrayOf(1) } },
        Triple("wia-status-signer", "key usage") { it.editValue("2.5.29.15") { value -> value.body = byteArrayOf(6, 0xc0.toByte()) } },
        Triple("verifier-request-signer", "EKU") { it.editValue("2.5.29.37") { value -> value[0].body = changeLast(value[0].body) } },
        Triple("pid-mdoc-document-signer", "CRL distribution point") {
            it.editValue("2.5.29.31") { value -> value[0][0][0][0].body = changeLast(value[0][0][0][0].body) }
        },
        Triple("device-signing-ca", "serial") { it[1].body = byteArrayOf(0x01) + ByteArray(16) { 7 } },
        Triple("wp-wia-signer", "AKI") { it.editValue("2.5.29.35") { value -> value[0].body = changeLast(value[0].body) } },
        Triple("poa-mdoc-document-signer", "SKI") { it.editValue("2.5.29.14") { value -> value.body = changeLast(value.body) } },
        Triple("verifier-request-signer", "leaf binding") { changeString("1.3.6.1.4.1.55555.24.2", 7) { v -> v + "x" }(it) },
        Triple("rp-access-ca", "root binding") { changeString("1.3.6.1.4.1.55555.24.1", 4) { horizon.expiresAt.plusSeconds(1).toString() }(it) },
    )
    for ((subject, property, change) in negatives) {
        val mutated = chain.sign(subject, editTbs(chain.tbs.getValue(subject), change))
        val message = runCatching { oracleCheck(chain.certificates + (subject to mutated)) }.exceptionOrNull()?.message
        check(message == "canon certificate oracle refused $subject: $property") { "$subject $property: $message" }
    }
    val forged = chain.sign("wp-ka-signer", chain.tbs.getValue("wp-ka-signer"), spareKey)
    check(runCatching { oracleCheck(chain.certificates + ("wp-ka-signer" to forged)) }.exceptionOrNull()?.message ==
        "canon certificate oracle refused wp-ka-signer: path")
    check(runCatching { oracleCheck(chain.certificates, listOf(spire, chain.certificates.getValue("rp-access-ca"))) }
        .exceptionOrNull()?.message == "canon certificate oracle refused set: distinct SPKI")
    // Independence: the oracle names no plan, builder or encoder symbol, and only verifier text guards its literals.
    val source = Files.readString(Path.of("src/test/kotlin/bg/openwallet/infra/keys/CanonCertificateOracle.kt"))
    for (symbol in listOf("RunCertificatePlan", "RunCertificateRow", "requireIntent", "OwnerLockProducer", "X509Builder",
            "Der.", "createRoot", "createLeaf", "issuerName", "SyntheticRpAccessCa")) {
        check(symbol !in source) { "the canonical oracle references $symbol" }
    }
    // Drift guard: a changed verifier literal stops the oracle; a builder-side edit of the same file does not.
    val copy = Files.createTempDirectory("bgow-oracle-drift-")
    try {
        val files = CanonCertificateOracleFiles + "baseline/test-profiles/onboarding-synthetic-v1.yaml"
        for (file in files) {
            Files.createDirectories(copy.resolve(file).parent)
            Files.copy(certificateRepository.resolve(file), copy.resolve(file))
        }
        val rp = copy.resolve(CanonCertificateOracleFiles.first())
        val original = Files.readString(rp)
        Files.writeString(rp, original.replace("private val issuerName = X500Name(\"CN=BGOW Synthetic RP Access CA \${horizon.runId}\")",
            "private val issuerName = X500Name(\"CN=presented pre-run root\")").also { check(it != original) })
        CanonCertificateOracle(copy).check(horizon.profileId, horizon.runId, horizon.runStart, horizon.expiresAt,
            chain.certificates, spkis, RP_BINDING_FIXTURE)
        Files.writeString(rp, original.replace("Duration.ofDays(30)", "Duration.ofDays(29)"))
        check(runCatching { CanonCertificateOracle(copy) }.exceptionOrNull()?.message?.startsWith("verifier literal drifted") == true)
    } finally { copy.toFile().deleteRecursively() }
    println("NON_LIVE_CONTRACT_ONLY canon certificate oracle: 17 controlled certificates and nine roots accepted, " +
        "${negatives.size + 2} one-property negatives refused for their property, drift guard verifier-only")
}

/** The consumer sources whose literals the oracle guards (RP access first). */
private val CanonCertificateOracleFiles = listOf(
    "adapters/rp-access-ca/src/main/kotlin/bg/openwallet/adapters/rpaccessca/RpAccessCa.kt",
    "adapters/rp-access-ca/src/main/kotlin/bg/openwallet/adapters/rpaccessca/RpAccessValidator.kt",
    "services/validation-service/src/main/kotlin/bg/openwallet/validationservice/MdocEngine.kt",
    "services/validation-service/src/main/kotlin/bg/openwallet/validationservice/Primitives.kt",
    "services/validation-service/src/main/kotlin/bg/openwallet/validationservice/WalletAttestationEngine.kt",
    "services/validation-service/src/main/kotlin/bg/openwallet/validationservice/PadesEngine.kt",
)
