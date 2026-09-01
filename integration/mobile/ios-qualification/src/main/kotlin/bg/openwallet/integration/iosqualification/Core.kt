package bg.openwallet.integration.iosqualification

import java.io.ByteArrayInputStream
import java.math.BigInteger
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import java.security.cert.CertPathValidator
import java.security.cert.CertificateFactory
import java.security.cert.PKIXParameters
import java.security.cert.TrustAnchor
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.time.Instant
import java.util.Base64
import java.util.Date

internal fun sha256(bytes: ByteArray): String =
    MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

internal object StrictJson {
    fun parse(bytes: ByteArray): Any? {
        require(bytes.isNotEmpty()) { "JSON_EMPTY" }
        require(bytes.take(3) != listOf(0xef.toByte(), 0xbb.toByte(), 0xbf.toByte())) { "JSON_BOM" }
        val parser = Parser(bytes.toString(StandardCharsets.UTF_8))
        val value = parser.value()
        parser.whitespace()
        require(parser.done()) { "JSON_TRAILING_OCTETS" }
        return value
    }

    fun parseObject(bytes: ByteArray): Map<String, Any?> = objectValue(parse(bytes), "JSON_ROOT_NOT_OBJECT")
    fun canonicalBytes(value: Any?): ByteArray = canonical(value).toByteArray(StandardCharsets.UTF_8)
    fun canonical(value: Any?): String = when (value) {
        null -> "null"
        is Boolean -> value.toString()
        is Byte, is Short, is Int, is Long -> value.toString()
        is String -> buildString {
            append('"')
            value.forEach { character ->
                when (character) {
                    '"' -> append("\\\"")
                    '\\' -> append("\\\\")
                    '\b' -> append("\\b")
                    '\u000c' -> append("\\f")
                    '\n' -> append("\\n")
                    '\r' -> append("\\r")
                    '\t' -> append("\\t")
                    else -> if (character.code < 0x20) append("\\u%04x".format(character.code)) else append(character)
                }
            }
            append('"')
        }
        is List<*> -> value.joinToString(prefix = "[", postfix = "]", separator = ",") { canonical(it) }
        is Map<*, *> -> value.entries.map { entry ->
            require(entry.key is String) { "JSON_OBJECT_KEY_NOT_STRING" }
            (entry.key as String) to entry.value
        }.sortedBy { it.first }.joinToString(prefix = "{", postfix = "}", separator = ",") {
            canonical(it.first) + ":" + canonical(it.second)
        }
        else -> error("JSON_UNSUPPORTED_VALUE")
    }

    private class Parser(private val input: String) {
        private var index = 0
        fun done() = index == input.length
        fun whitespace() { while (index < input.length && input[index] in " \t\r\n") index++ }
        fun value(): Any? {
            whitespace(); require(index < input.length) { "JSON_UNEXPECTED_END" }
            return when (input[index]) {
                '{' -> objectValue()
                '[' -> arrayValue()
                '"' -> stringValue()
                't' -> literal("true", true)
                'f' -> literal("false", false)
                'n' -> literal("null", null)
                '-', in '0'..'9' -> integerValue()
                else -> error("JSON_UNEXPECTED_TOKEN:${input[index]}:$index")
            }
        }
        private fun objectValue(): Map<String, Any?> {
            index++; whitespace(); val result = linkedMapOf<String, Any?>()
            if (consume('}')) return result
            while (true) {
                whitespace(); require(index < input.length && input[index] == '"') { "JSON_OBJECT_KEY_REQUIRED" }
                val key = stringValue(); require(key !in result) { "JSON_DUPLICATE_MEMBER:$key" }
                whitespace(); require(consume(':')) { "JSON_COLON_REQUIRED" }; result[key] = value(); whitespace()
                if (consume('}')) return result
                require(consume(',')) { "JSON_OBJECT_SEPARATOR_REQUIRED" }
            }
        }
        private fun arrayValue(): List<Any?> {
            index++; whitespace(); val result = mutableListOf<Any?>()
            if (consume(']')) return result
            while (true) {
                result += value(); whitespace(); if (consume(']')) return result
                require(consume(',')) { "JSON_ARRAY_SEPARATOR_REQUIRED" }
            }
        }
        private fun stringValue(): String {
            require(consume('"')) { "JSON_STRING_REQUIRED" }; val result = StringBuilder()
            while (index < input.length) {
                when (val character = input[index++]) {
                    '"' -> return result.toString()
                    '\\' -> {
                        require(index < input.length) { "JSON_ESCAPE_TRUNCATED" }
                        when (val escaped = input[index++]) {
                            '"', '\\', '/' -> result.append(escaped)
                            'b' -> result.append('\b'); 'f' -> result.append('\u000c'); 'n' -> result.append('\n')
                            'r' -> result.append('\r'); 't' -> result.append('\t')
                            'u' -> { require(index + 4 <= input.length); result.append(input.substring(index, index + 4).toInt(16).toChar()); index += 4 }
                            else -> error("JSON_ESCAPE_INVALID:$escaped")
                        }
                    }
                    else -> { require(character.code >= 0x20) { "JSON_CONTROL_IN_STRING" }; result.append(character) }
                }
            }
            error("JSON_STRING_UNTERMINATED")
        }
        private fun integerValue(): Long {
            val start = index; if (input[index] == '-') index++; require(index < input.length)
            if (input[index] == '0') { index++; require(index == input.length || input[index] !in '0'..'9') { "JSON_NUMBER_LEADING_ZERO" } }
            else { require(input[index] in '1'..'9'); while (index < input.length && input[index] in '0'..'9') index++ }
            require(index == input.length || input[index] !in ".eE") { "JSON_FLOAT_PROHIBITED" }
            return input.substring(start, index).toLongOrNull() ?: error("JSON_INTEGER_OUT_OF_RANGE")
        }
        private fun <T> literal(text: String, value: T): T { require(input.startsWith(text, index)); index += text.length; return value }
        private fun consume(value: Char): Boolean = if (index < input.length && input[index] == value) { index++; true } else false
    }
}

internal fun objectValue(value: Any?, reason: String): Map<String, Any?> {
    require(value is Map<*, *> && value.keys.all { it is String }) { reason }
    @Suppress("UNCHECKED_CAST") return value as Map<String, Any?>
}
internal fun arrayValue(value: Any?, reason: String): List<Any?> { require(value is List<*>) { reason }; return value }
internal fun stringValue(value: Any?, reason: String): String { require(value is String) { reason }; return value }
internal fun longValue(value: Any?, reason: String): Long { require(value is Long) { reason }; return value }

internal object SchemaValidator {
    fun validate(value: Any?, schemaValue: Any?, location: String = "$") {
        val schema = objectValue(schemaValue, "SCHEMA_NODE:$location")
        when (schema["type"]) {
            "object" -> require(value is Map<*, *>) { "LOCK_SCHEMA_TYPE:$location:object" }
            "array" -> require(value is List<*>) { "LOCK_SCHEMA_TYPE:$location:array" }
            "string" -> require(value is String) { "LOCK_SCHEMA_TYPE:$location:string" }
            "integer" -> require(value is Long) { "LOCK_SCHEMA_TYPE:$location:integer" }
        }
        schema["const"]?.let { require(value == it) { "LOCK_SCHEMA_CONST:$location" } }
        schema["enum"]?.let { require(value in arrayValue(it, "SCHEMA_ENUM:$location")) { "LOCK_SCHEMA_ENUM:$location" } }
        when (value) {
            is String -> {
                schema["pattern"]?.let { require(Regex(stringValue(it, "SCHEMA_PATTERN")).matches(value)) { "LOCK_SCHEMA_PATTERN:$location" } }
                schema["maxLength"]?.let { require(value.length.toLong() <= longValue(it, "SCHEMA_MAX_LENGTH")) { "LOCK_SCHEMA_MAX_LENGTH:$location" } }
            }
            is Long -> {
                schema["minimum"]?.let { require(value >= longValue(it, "SCHEMA_MINIMUM")) { "LOCK_SCHEMA_MINIMUM:$location" } }
                schema["maximum"]?.let { require(value <= longValue(it, "SCHEMA_MAXIMUM")) { "LOCK_SCHEMA_MAXIMUM:$location" } }
            }
            is Map<*, *> -> {
                val row = objectValue(value, "SCHEMA_OBJECT:$location")
                val required = schema["required"]?.let { arrayValue(it, "SCHEMA_REQUIRED").map { field -> stringValue(field, "SCHEMA_REQUIRED_FIELD") }.toSet() }.orEmpty()
                require(row.keys.containsAll(required)) { "LOCK_SCHEMA_REQUIRED:$location" }
                val properties = schema["properties"]?.let { objectValue(it, "SCHEMA_PROPERTIES") }.orEmpty()
                if (schema["additionalProperties"] == false) require(row.keys.all { it in properties }) { "LOCK_SCHEMA_ADDITIONAL:$location" }
                row.forEach { (field, child) -> properties[field]?.let { validate(child, it, "$location.$field") } }
            }
            is List<*> -> {
                schema["minItems"]?.let { require(value.size.toLong() >= longValue(it, "SCHEMA_MIN_ITEMS")) { "LOCK_SCHEMA_MIN_ITEMS:$location" } }
                schema["maxItems"]?.let { require(value.size.toLong() <= longValue(it, "SCHEMA_MAX_ITEMS")) { "LOCK_SCHEMA_MAX_ITEMS:$location" } }
                schema["items"]?.let { childSchema -> value.forEachIndexed { index, child -> validate(child, childSchema, "$location[$index]") } }
                if (schema["uniqueItems"] == true) require(value.map(StrictJson::canonical).distinct().size == value.size) { "LOCK_SCHEMA_UNIQUE:$location" }
            }
        }
    }
}

internal object CanonicalArtifactValidator {
    fun validate(bytes: ByteArray, schemaBytes: ByteArray, identity: String): Map<String, Any?> {
        val schema = StrictJson.parseObject(schemaBytes)
        val maximum = longValue(schema["x-bgow-maximum-bytes"], "${identity}_SCHEMA_MAXIMUM")
        require(bytes.isNotEmpty() && bytes.size.toLong() <= maximum) { "${identity}_SCHEMA_MAXIMUM" }
        val value = StrictJson.parseObject(bytes)
        require(bytes.contentEquals(StrictJson.canonicalBytes(value))) { "${identity}_NOT_RFC8785_JCS" }
        runCatching { SchemaValidator.validate(value, schema) }.getOrElse { failure ->
            error("${identity}_SCHEMA_INVALID:${failure.message}")
        }
        return value
    }
}

internal object OwnerLockValidator {
    val forbiddenNames = setOf(
        "artifact", "artifacts", "archive", "ipa", "signature", "signing_time", "source_commit", "finding", "findings",
        "result", "results", "evidence", "self_digest", "self_sha256", "provenance", "install", "cleanup",
    )
    private val verifierIds = listOf("codesign", "otool", "plutil", "security", "xcodebuild", "xcrun")

    fun validate(bytes: ByteArray, schemaBytes: ByteArray): Map<String, Any?> {
        val schema = StrictJson.parseObject(schemaBytes)
        require(bytes.isNotEmpty() && bytes.size.toLong() <= longValue(schema["x-bgow-maximum-bytes"], "LOCK_MAXIMUM")) { "LOCK_MAXIMUM_BYTES" }
        val root = StrictJson.parseObject(bytes)
        require(bytes.contentEquals(StrictJson.canonicalBytes(root))) { "LOCK_NOT_RFC8785_JCS" }
        val forbidden = allNames(root).firstOrNull { it in forbiddenNames }
        require(forbidden == null) { "LOCK_FORBIDDEN_POST_SIGN_FIELD:$forbidden" }
        rejectUnresolved(root)
        SchemaValidator.validate(root, schema)
        val required = arrayValue(schema["required"], "LOCK_REQUIRED").map { stringValue(it, "LOCK_REQUIRED_FIELD") }.toSet()
        require(required.size == 47 && root.keys == required) { "LOCK_REQUIRED_47_FIELDS" }
        val tools = arrayValue(root["verifier_tools"], "LOCK_VERIFIER_TOOLS").map { objectValue(it, "LOCK_VERIFIER_TOOL") }
        require(tools.map { it["tool_id"] } == verifierIds) { "LOCK_VERIFIER_TOOL_ORDER" }
        val anchors = arrayValue(root["apple_trust_anchors"], "LOCK_ANCHORS").map { objectValue(it, "LOCK_ANCHOR") }
        require(anchors.map { stringValue(it["certificate_der_sha256"], "LOCK_ANCHOR_DIGEST") }.let { it == it.distinct().sorted() }) { "LOCK_ANCHOR_ORDER" }
        val chain = arrayValue(root["ordered_chain_der_sha256"], "LOCK_CHAIN").map { stringValue(it, "LOCK_CHAIN_DIGEST") }
        require(chain.first() == root["leaf_certificate_der_sha256"]) { "LOCK_CHAIN_LEAF_BINDING" }
        val eku = arrayValue(root["code_signing_eku"], "LOCK_EKU").map { stringValue(it, "LOCK_EKU_OID") }
        require(eku == eku.distinct().sorted()) { "LOCK_CODE_SIGNING_EKU_ORDER" }
        require("1.3.6.1.5.5.7.3.3" in eku) { "LOCK_CODE_SIGNING_EKU_REQUIRED" }
        val objects = arrayValue(root["expected_code_objects"], "LOCK_CODE_OBJECTS").map { objectValue(it, "LOCK_CODE_OBJECT") }
        val paths = objects.map { stringValue(it["relative_path"], "LOCK_CODE_OBJECT_PATH") }
        require(paths == paths.distinct().sorted()) { "LOCK_CODE_OBJECT_ORDER" }
        require(paths.firstOrNull() == "Payload/BGOpenWallet.app") { "LOCK_CODE_OBJECT_ROOT" }
        require(root["team_id"] == root["application_identifier_prefix"]) { "LOCK_TEAM_PREFIX_BINDING" }
        val runBytes = Base64.getUrlDecoder().decode(stringValue(root["run_id"], "LOCK_RUN_ID"))
        require(runBytes.size == 16 && Base64.getUrlEncoder().withoutPadding().encodeToString(runBytes) == root["run_id"]) { "LOCK_RUN_ID_CANONICAL" }
        val expectedBundle = "bg.openwallet.synthetic.r${runBytes.joinToString("") { "%02x".format(it) }}.wallet"
        require(root["bundle_id"] == expectedBundle) { "LOCK_BUNDLE_RUN_BINDING" }
        require(Instant.parse(stringValue(root["leaf_not_before"], "LOCK_LEAF_NOT_BEFORE")) <= Instant.parse(stringValue(root["input_qualified_at"], "LOCK_INPUT_TIME"))) { "LOCK_LEAF_TIME_START" }
        require(Instant.parse(stringValue(root["provisioning_profile_created_at"], "LOCK_PROFILE_CREATED")) <= Instant.parse(stringValue(root["input_qualified_at"], "LOCK_INPUT_TIME"))) { "LOCK_PROFILE_TIME_START" }
        return root
    }

    fun validateRepositoryBindings(root: Map<String, Any?>, repositoryRoot: Path, packageResolved: ByteArray) {
        require(root["baseline_versions_lock_sha256"] == sha256(Files.readAllBytes(repositoryRoot.resolve("baseline/versions.lock")))) { "LOCK_BASELINE_BINDING" }
        val toolchainsBytes = Files.readAllBytes(repositoryRoot.resolve("scripts/build/toolchains.lock.json"))
        require(root["toolchains_lock_sha256"] == sha256(toolchainsBytes)) { "LOCK_TOOLCHAINS_BINDING" }
        require(root["package_resolved_sha256"] == sha256(packageResolved)) { "LOCK_PACKAGE_RESOLVED_BINDING" }
        val accepted = StrictJson.parseObject(toolchainsBytes)
        require(StrictJson.canonicalBytes(root["static_assessment_tool"]).contentEquals(StrictJson.canonicalBytes(accepted["mobile_static_assessment"]))) {
            "LOCK_STATIC_TOOL_BYTE_BINDING"
        }
    }

    private fun allNames(value: Any?): Sequence<String> = sequence {
        when (value) {
            is Map<*, *> -> value.forEach { (key, child) -> if (key is String) yield(key); yieldAll(allNames(child)) }
            is List<*> -> value.forEach { yieldAll(allNames(it)) }
        }
    }
    private fun rejectUnresolved(value: Any?) {
        when (value) {
            is String -> {
                require(value !in setOf("PENDING", "TBD", "TODO", "PLACEHOLDER", "UNRESOLVED")) { "LOCK_PLACEHOLDER_VALUE:$value" }
                if (Regex("^[0-9a-f]{64}$").matches(value)) require(value.any { it != '0' }) { "LOCK_ZERO_DIGEST" }
            }
            is Map<*, *> -> value.values.forEach(::rejectUnresolved)
            is List<*> -> value.forEach(::rejectUnresolved)
        }
    }
}

internal enum class TriggerKind { ARTIFACT, EXECUTION_EVIDENCE, EXECUTABLE_SET }
internal data class UnresolvedOracle(
    val oracle: String, val criteria: Set<String>, val missingInput: String, val ownerTask: String,
    val triggerKind: TriggerKind, val triggerTarget: String, val triggerSelector: String, val reason: String,
)
internal enum class AdmissionOperation(val rejection: String) {
    PHYSICAL_IPA_SIGNING_VERIFICATION("UNRESOLVED_QUALIFICATION_PHYSICAL_IPA_SIGNING_VERIFICATION"),
    RELEASE_AGGREGATION("UNRESOLVED_QUALIFICATION_RELEASE_AGGREGATION"),
    PASS_CLAIM("UNRESOLVED_QUALIFICATION_PASS_CLAIM"),
}

internal object UnresolvedQualification {
    private val headers = listOf("oracle", "criteria", "state", "missing_input", "owner_task", "trigger_kind", "trigger_target", "trigger_selector", "reason")
    private val required = setOf(
        "RUN_ID", "RELEASE_RUN_CONTEXT_SHA256", "PACKAGE_RESOLVED_SHA256", "APPLE_VERIFIER_TOOLS", "APPLE_TOOLCHAIN_RUN",
        "INPUT_QUALIFIED_TIME", "APPLE_SIGNING_MATERIAL", "APPLE_TRUST_REVIEW", "PROTECTED_MAPPING_LIFECYCLE",
        "ARCHIVE_CODE_OBJECT_PROJECTION", "PHYSICAL_SIGNING_VERIFICATION", "PHYSICAL_IPA_MOBSF", "PHYSICAL_INSTALL_CLEANUP", "SECURE_ENCLAVE_BOUNDARY",
    )
    private val artifactTargets = mapOf(
        "RELEASE_RUN_CONTEXT" to "infra/platform/local/locks/synthetic-release-run-context-v1.lock.json",
        "PACKAGE_RESOLVED" to "apps/ios-wallet/Package.resolved",
    )
    private val evidenceTargets = mapOf(
        "APPLE_TOOLCHAIN_RUN_RECEIPT" to "apple-toolchain-run-receipt-v1", "INPUT_QUALIFIED_TIME_PROOF_RECEIPT" to "input-qualified-time-proof-receipt-v1",
        "APPLE_SIGNING_MATERIAL_VALIDATION" to "apple-signing-material-validation-v1", "APPLE_TRUST_REVIEW_RESULT" to "apple-trust-review-v1",
        "PROTECTED_MAPPING_LIFECYCLE_RESULT" to "protected-mapping-lifecycle-v1", "ARCHIVE_CODE_OBJECT_PROJECTION_RESULT" to "archive-code-object-projection-v1",
        "PHYSICAL_SIGNING_VERIFICATION_RESULT" to "physical-signing-verification-v1", "PHYSICAL_IPA_MOBSF_RESULT" to "physical-ipa-mobsf-result-v1",
        "PHYSICAL_INSTALL_CLEANUP_RESULT" to "physical-install-cleanup-v1", "SECURE_ENCLAVE_BOUNDARY_RESULT" to "secure-enclave-boundary-v1",
    ).mapValues { "integration/mobile/ios-qualification/results/${it.value}.dsse.json" }

    fun load(path: Path, available: (UnresolvedOracle) -> Boolean = { false }): List<UnresolvedOracle> {
        val lines = Files.readAllLines(path); require(lines.isNotEmpty() && lines.first().split('\t') == headers) { "UNRESOLVED_LEDGER_HEADERS" }
        require(lines.none { it.endsWith(' ') || it.endsWith('\t') }) { "UNRESOLVED_LEDGER_TRAILING_WHITESPACE" }
        val rows = lines.drop(1).filter(String::isNotBlank).mapIndexed { index, line ->
            val cells = line.split('\t'); require(cells.size == headers.size && cells.all(String::isNotBlank)) { "UNRESOLVED_LEDGER_ROW:${index + 2}" }
            val row = headers.zip(cells).toMap(); val oracle = row.getValue("oracle")
            require(row["state"] == "UNRESOLVED_QUALIFICATION" && row["owner_task"] == "BGOW-001.49") { "UNRESOLVED_ROW_STATE_OR_OWNER:$oracle" }
            val kind = runCatching { TriggerKind.valueOf(row.getValue("trigger_kind")) }.getOrElse { error("UNRESOLVED_TRIGGER_KIND:$oracle") }
            val target = row.getValue("trigger_target"); val selector = row.getValue("trigger_selector")
            when (kind) {
                TriggerKind.ARTIFACT -> require(artifactTargets[selector] == target) { "UNRESOLVED_ARTIFACT_TRIGGER_BINDING:$oracle" }
                TriggerKind.EXECUTION_EVIDENCE -> require(evidenceTargets[selector] == target) { "UNRESOLVED_EXECUTION_TRIGGER_BINDING:$oracle" }
                TriggerKind.EXECUTABLE_SET -> require(selector == "ALL_REQUIRED_APPLE_EXECUTABLES" && target == "codesign,otool,plutil,security,xcodebuild,xcrun") { "UNRESOLVED_EXECUTABLE_TRIGGER_BINDING:$oracle" }
            }
            UnresolvedOracle(oracle, row.getValue("criteria").split(',').toSet(), row.getValue("missing_input"), row.getValue("owner_task"), kind, target, selector, row.getValue("reason"))
        }
        require(rows.map { it.oracle }.toSet().containsAll(required) && rows.map { it.oracle }.distinct().size == rows.size) { "UNRESOLVED_REQUIRED_ORACLE_MISSING" }
        return rows.filterNot(available)
    }
    fun admit(rows: List<UnresolvedOracle>, operation: AdmissionOperation) { require(rows.isEmpty()) { operation.rejection + ":" + rows.first().reason } }
}

internal data class DerNode(val tag: Int, val encoded: ByteArray, val content: ByteArray, val children: List<DerNode>)
internal object Der {
    fun parse(bytes: ByteArray): DerNode { val parsed = parseAt(bytes, 0); require(parsed.second == bytes.size) { "DER_TRAILING_OCTETS" }; return parsed.first }
    fun children(content: ByteArray): List<DerNode> { val output = mutableListOf<DerNode>(); var offset = 0; while (offset < content.size) { val parsed = parseAt(content, offset); output += parsed.first; offset = parsed.second }; return output }
    private fun parseAt(bytes: ByteArray, start: Int): Pair<DerNode, Int> {
        require(start < bytes.size) { "DER_TRUNCATED_TAG" }; val tag = bytes[start].toInt() and 0xff; var offset = start + 1
        require(offset < bytes.size) { "DER_TRUNCATED_LENGTH" }; val first = bytes[offset++].toInt() and 0xff
        val length = if (first < 128) first else {
            val count = first and 0x7f; require(count in 1..4 && offset + count <= bytes.size && bytes[offset] != 0.toByte()) { "DER_LENGTH_NONCANONICAL" }
            var value = 0; repeat(count) { value = (value shl 8) or (bytes[offset++].toInt() and 0xff) }; require(value >= 128) { "DER_LENGTH_NONCANONICAL" }; value
        }
        require(offset + length <= bytes.size) { "DER_TRUNCATED_CONTENT" }
        val content = bytes.copyOfRange(offset, offset + length); val encoded = bytes.copyOfRange(start, offset + length)
        val constructed = tag and 0x20 != 0
        return DerNode(tag, encoded, content, if (constructed) children(content) else emptyList()) to (offset + length)
    }
    fun oid(node: DerNode): String {
        require(node.tag == 0x06 && node.content.isNotEmpty()) { "DER_OID_REQUIRED" }; val output = mutableListOf<Int>()
        val first = node.content[0].toInt() and 0xff; output += minOf(first / 40, 2); output += first - output[0] * 40
        var value = 0L
        node.content.drop(1).forEachIndexed { index, byte ->
            val octet = byte.toInt() and 0xff; require(!(value == 0L && octet == 0x80)) { "DER_OID_NONCANONICAL" }; value = (value shl 7) or (octet and 0x7f).toLong()
            if (octet and 0x80 == 0) { output += value.toInt(); value = 0 }
            else require(index != node.content.size - 2) { "DER_OID_TRUNCATED" }
        }
        return output.joinToString(".")
    }
    fun algorithm(node: DerNode): Pair<String, String> {
        require(node.tag == 0x30 && node.children.size in 1..2) { "DER_ALGORITHM_IDENTIFIER" }
        return oid(node.children[0]) to if (node.children.size == 1) "ABSENT" else node.children[1].encoded.joinToString("") { "%02x".format(it) }
    }
    fun wrap(tag: Int, content: ByteArray): ByteArray {
        val length = if (content.size < 128) byteArrayOf(content.size.toByte()) else {
            val raw = BigInteger.valueOf(content.size.toLong()).toByteArray().dropWhile { it == 0.toByte() }.toByteArray()
            byteArrayOf((0x80 or raw.size).toByte()) + raw
        }
        return byteArrayOf(tag.toByte()) + length + content
    }
}

internal data class CertificateAlgorithms(val spkiOid: String, val spkiParameters: String, val signature: String)
internal object AppleDerValidator {
    private val factory = CertificateFactory.getInstance("X.509")
    fun certificate(bytes: ByteArray): X509Certificate = factory.generateCertificate(ByteArrayInputStream(bytes)) as X509Certificate
    fun algorithms(bytes: ByteArray): CertificateAlgorithms {
        val root = Der.parse(bytes); require(root.tag == 0x30 && root.children.size == 3) { "CERTIFICATE_DER_SHAPE" }
        val tbs = root.children[0]; val signatureIndex = if (tbs.children.firstOrNull()?.tag == 0xa0) 2 else 1
        val inner = tbs.children[signatureIndex]; val outer = root.children[1]
        require(inner.encoded.contentEquals(outer.encoded)) { "CERTIFICATE_TBS_OUTER_ALGORITHM_MISMATCH" }
        val cert = certificate(bytes); val spki = Der.parse(cert.publicKey.encoded); val algorithm = Der.algorithm(spki.children[0]); val signature = Der.algorithm(outer)
        return CertificateAlgorithms(algorithm.first, algorithm.second, signature.first + ":" + signature.second)
    }

    fun uniquePath(certificates: List<ByteArray>, leafDigest: String, anchorDigests: Set<String>, start: Instant, end: Instant, requireCodeSigning: Boolean): List<String> {
        require(certificates.map(::sha256).distinct().size == certificates.size) { "CERTIFICATE_PATH_DUPLICATE_DER" }
        val rows = certificates.associateBy(::sha256); val leafBytes = rows[leafDigest] ?: error("CERTIFICATE_PATH_LEAF_MISSING")
        val leaf = certificate(leafBytes); require(leaf.basicConstraints < 0 && leaf.keyUsage?.getOrNull(0) == true) { "CERTIFICATE_PATH_LEAF_USAGE" }
        if (requireCodeSigning) require("1.3.6.1.5.5.7.3.3" in (leaf.extendedKeyUsage ?: emptyList())) { "CERTIFICATE_PATH_CODE_SIGNING_EKU" }
        fun valid(cert: X509Certificate) = !start.isBefore(cert.notBefore.toInstant()) && !end.isAfter(cert.notAfter.toInstant())
        require(valid(leaf)) { "CERTIFICATE_PATH_INTERVAL" }
        val paths = mutableListOf<List<String>>()
        val rejected = mutableListOf<String>()
        fun validateCandidate(path: List<String>) {
            val chain = path.map { certificate(rows.getValue(it)) }
            chain.drop(1).forEachIndexed { parentIndex, parent ->
                require(parent.basicConstraints >= 0 && parent.keyUsage?.getOrNull(5) == true) { "CERTIFICATE_PATH_PARENT_USAGE" }
                require(valid(parent)) { "CERTIFICATE_PATH_INTERVAL" }
                val subordinateNonSelfIssuedCas = chain.subList(1, parentIndex + 1).count { candidate ->
                    candidate.basicConstraints >= 0 && candidate.subjectX500Principal != candidate.issuerX500Principal
                }
                require(parent.basicConstraints == Int.MAX_VALUE || subordinateNonSelfIssuedCas <= parent.basicConstraints) {
                    "CERTIFICATE_PATH_LENGTH_CONSTRAINT"
                }
            }
            val anchor = chain.last()
            require(anchor.issuerX500Principal == anchor.subjectX500Principal) { "CERTIFICATE_ANCHOR_NOT_SELF_ISSUED" }
            runCatching { anchor.verify(anchor.publicKey) }.getOrElse { error("CERTIFICATE_ANCHOR_SELF_SIGNATURE") }
            val certPath = factory.generateCertPath(chain.dropLast(1))
            listOf(start, end).forEach { instant ->
                val parameters = PKIXParameters(setOf(TrustAnchor(anchor, null))).apply {
                    isRevocationEnabled = false
                    date = Date.from(instant)
                }
                runCatching { CertPathValidator.getInstance("PKIX").validate(certPath, parameters) }
                    .getOrElse { error("CERTIFICATE_PATH_PKIX:${it.message}") }
            }
        }
        fun walk(currentDigest: String, path: List<String>) {
            val current = certificate(rows.getValue(currentDigest))
            if (currentDigest in anchorDigests) {
                runCatching { validateCandidate(path) }
                    .onSuccess { paths += path }
                    .onFailure { rejected += it.message.orEmpty() }
                return
            }
            rows.filterKeys { it !in path }.forEach { (parentDigest, parentBytes) ->
                val parent = certificate(parentBytes)
                if (current.issuerX500Principal != parent.subjectX500Principal) return@forEach
                val verifies = runCatching { current.verify(parent.publicKey) }.isSuccess
                if (!verifies) return@forEach
                walk(parentDigest, path + parentDigest)
            }
        }
        walk(leafDigest, listOf(leafDigest))
        if (paths.isEmpty()) rejected.firstOrNull { it.startsWith("CERTIFICATE_PATH_LENGTH_CONSTRAINT") }?.let(::error)
        if (paths.isEmpty()) rejected.firstOrNull()?.let(::error)
        require(paths.size == 1) { "CERTIFICATE_PATH_NOT_UNIQUE:${paths.size}" }
        return paths.single()
    }
}

internal data class CmsValidation(
    val content: ByteArray, val signerInfoSha256: String, val signerCertificateSha256: String, val orderedChain: List<String>,
)
internal object AppleCmsValidator {
    private const val SIGNED_DATA = "1.2.840.113549.1.7.2"
    private const val DATA = "1.2.840.113549.1.7.1"
    private const val CONTENT_TYPE = "1.2.840.113549.1.9.3"
    private const val MESSAGE_DIGEST = "1.2.840.113549.1.9.4"

    internal fun signedAttributeMap(nodes: List<DerNode>): Map<String, DerNode> {
        val attributes = nodes.associate { attribute ->
            require(attribute.tag == 0x30 && attribute.children.size == 2) { "CMS_SIGNED_ATTRIBUTE_SHAPE" }
            Der.oid(attribute.children[0]) to attribute.children[1]
        }
        require(attributes.size == nodes.size) { "CMS_SIGNED_ATTRIBUTE_DUPLICATE_OID" }
        return attributes
    }

    internal fun exactlyOneAttributeValue(attributes: Map<String, DerNode>, oid: String, missingReason: String, cardinalityReason: String): DerNode {
        val values = attributes[oid]?.children ?: error(missingReason)
        require(values.size == 1) { cardinalityReason }
        return values.first()
    }

    internal fun uniqueSignerCertificate(embeddedCertificateBytes: List<ByteArray>, sid: DerNode): X509Certificate {
        val matches = embeddedCertificateBytes.map(AppleDerValidator::certificate).filter { cert ->
            sid.tag == 0x30 && sid.children.size == 2 && sid.children[0].encoded.contentEquals(Der.parse(cert.issuerX500Principal.encoded).encoded) &&
                BigInteger(sid.children[1].content) == cert.serialNumber
        }
        require(matches.size == 1) { "CMS_SIGNER_CERTIFICATE_NOT_UNIQUE" }
        return matches.first()
    }

    fun validate(
        cms: ByteArray,
        expectedContent: ByteArray,
        anchors: Set<String>,
        start: Instant,
        end: Instant,
        reviewedTrustCertificates: List<ByteArray> = emptyList(),
    ): CmsValidation {
        val contentInfo = Der.parse(cms); require(contentInfo.tag == 0x30 && contentInfo.children.size == 2 && Der.oid(contentInfo.children[0]) == SIGNED_DATA) { "CMS_CONTENT_INFO" }
        val signedDataWrapper = contentInfo.children[1]
        require(signedDataWrapper.children.size == 1) { "CMS_SIGNED_DATA_CARDINALITY" }
        val signedData = signedDataWrapper.children.first(); require(signedData.tag == 0x30) { "CMS_SIGNED_DATA" }
        val eci = signedData.children[2]; require(Der.oid(eci.children[0]) == DATA && eci.children.size == 2) { "CMS_ECONTENT_TYPE_OR_DETACHED" }
        val contentWrappers = eci.children[1].children
        require(contentWrappers.size == 1) { "CMS_ECONTENT_CARDINALITY" }
        val octets = contentWrappers.first(); require(octets.tag == 0x04 && octets.content.contentEquals(expectedContent)) { "CMS_EXACT_EMBEDDED_CONTENT" }
        val certificateContainers = signedData.children.filter { it.tag == 0xa0 }
        require(certificateContainers.size == 1) { "CMS_CERTIFICATE_CONTAINER_CARDINALITY" }
        val certificateContainer = certificateContainers.first()
        val embeddedCertificateBytes = certificateContainer.children.filter { it.tag == 0x30 }.map { it.encoded }
        val certificateBytes = (embeddedCertificateBytes + reviewedTrustCertificates).distinctBy(::sha256)
        val signerSet = signedData.children.last(); require(signerSet.tag == 0x31 && signerSet.children.size == 1) { "CMS_SIGNER_INFO_CARDINALITY" }
        val signerInfo = signerSet.children.single(); val fields = signerInfo.children; require(fields.size >= 6) { "CMS_SIGNER_INFO_SHAPE" }
        val signedAttributeSets = fields.filter { it.tag == 0xa0 }
        require(signedAttributeSets.size == 1) { "CMS_SIGNED_ATTRIBUTES_CARDINALITY" }
        val signedAttributes = signedAttributeSets.first()
        val attributes = signedAttributeMap(signedAttributes.children)
        val contentTypeValue = exactlyOneAttributeValue(attributes, CONTENT_TYPE, "CMS_CONTENT_TYPE_ATTRIBUTE_MISSING", "CMS_CONTENT_TYPE_ATTRIBUTE")
        require(Der.oid(contentTypeValue) == DATA) { "CMS_CONTENT_TYPE_ATTRIBUTE" }
        val digestValue = exactlyOneAttributeValue(attributes, MESSAGE_DIGEST, "CMS_MESSAGE_DIGEST_ATTRIBUTE_MISSING", "CMS_MESSAGE_DIGEST_ATTRIBUTE")
        require(digestValue.tag == 0x04 && digestValue.content.contentEquals(MessageDigest.getInstance("SHA-256").digest(expectedContent))) { "CMS_MESSAGE_DIGEST_ATTRIBUTE" }
        val signer = uniqueSignerCertificate(embeddedCertificateBytes, fields[1])
        val signatureNode = fields.last { it.tag == 0x04 }; val signatureAlgorithm = Der.algorithm(fields[fields.indexOf(signedAttributes) + 1]).first
        val javaAlgorithm = when (signatureAlgorithm) {
            "1.2.840.113549.1.1.1", "1.2.840.113549.1.1.11" -> "SHA256withRSA"
            "1.2.840.10045.4.3.2" -> "SHA256withECDSA"
            else -> error("CMS_SIGNATURE_ALGORITHM_UNSUPPORTED:$signatureAlgorithm")
        }
        val signedBytes = Der.wrap(0x31, signedAttributes.content)
        val verifier = Signature.getInstance(javaAlgorithm); verifier.initVerify(signer.publicKey); verifier.update(signedBytes)
        require(verifier.verify(signatureNode.content)) { "CMS_SIGNATURE_INVALID" }
        val signerDigest = certificateBytes.single { sha256(it) == sha256(signer.encoded) }.let(::sha256)
        val chain = AppleDerValidator.uniquePath(certificateBytes, signerDigest, anchors, start, end, false)
        return CmsValidation(expectedContent.copyOf(), sha256(signerInfo.encoded), signerDigest, chain)
    }
}

internal enum class ProducerStage { ASSESSMENT_REQUEST, NORMALIZED_MOBSF_RESULT, IOS_DSSE_QUALIFICATION_RESULT, NATIVE_EVIDENCE }
internal data class MobSfFixtureContext(
    val repositoryRoot: Path,
    val runId: String,
    val assessedAt: String,
    val sourceCommit: String,
    val artifactBytes: ByteArray,
    val qualificationInputBytes: ByteArray,
    val toolchainsBytes: ByteArray,
    val trustedTimeProofBytes: ByteArray,
)
internal data class MobSfFixtureAdversary(
    val request: (Map<String, Any?>) -> Map<String, Any?> = { it },
    val normalizedResult: (Map<String, Any?>) -> Map<String, Any?> = { it },
    val qualificationPayload: (Map<String, Any?>) -> Map<String, Any?> = { it },
)
internal data class MobSfOutput(
    val request: Map<String, Any?>,
    val redactionEvidence: Map<String, Any?>,
    val normalizedResult: Map<String, Any?>,
    val qualificationPayload: Map<String, Any?>,
    val dsse: Map<String, Any?>,
    val nativeEvidence: Map<String, Any?>,
)
internal object MobSfFixtureProducer {
    private const val requestSchema = "packages/contracts/generated/evidence/mobile-static-assessment-request-v1.schema.json"
    private const val resultSchema = "packages/contracts/generated/evidence/mobile-static-assessment-result-v1.schema.json"
    private const val qualificationSchema = "packages/contracts/generated/evidence/ios-qualification-result-v1.schema.json"

    fun produce(
        context: MobSfFixtureContext,
        authoritativeToolBytes: ByteArray,
        qualificationToolBytes: ByteArray,
        resultToolBytes: ByteArray,
        outcome: String,
        trace: MutableList<ProducerStage>,
        adversary: MobSfFixtureAdversary = MobSfFixtureAdversary(),
    ): MobSfOutput {
        trace += ProducerStage.ASSESSMENT_REQUEST
        val toolchains = StrictJson.parseObject(context.toolchainsBytes)
        require(StrictJson.canonicalBytes(toolchains["mobile_static_assessment"]).contentEquals(authoritativeToolBytes)) {
            "STATIC_ASSESSMENT_TOOL_AUTHORITATIVE_BYTES_MISMATCH"
        }
        val request = validateArtifact(
            adversary.request(mapOf(
                "artifact_filename" to "ios-wallet-physical-ipa.ipa",
                "artifact_id" to "ios-wallet-physical-ipa",
                "artifact_sha256" to sha256(context.artifactBytes),
                "assessed_at" to context.assessedAt,
                "execution_overlay" to "SYNTHETIC_E2E_V1",
                "platform" to "IOS",
                "profile_id" to "onboarding-synthetic-v1",
                "qualification_lock_sha256" to sha256(context.qualificationInputBytes),
                "run_id" to context.runId,
                "schema_version" to 1,
                "toolchains_lock_sha256" to sha256(context.toolchainsBytes),
                "trusted_time_proof_jws_sha256" to sha256(context.trustedTimeProofBytes),
            )),
            context.repositoryRoot.resolve(requestSchema),
            "MOBILE_STATIC_ASSESSMENT_REQUEST",
        )
        trace += ProducerStage.NORMALIZED_MOBSF_RESULT
        require(qualificationToolBytes.contentEquals(authoritativeToolBytes)) { "STATIC_ASSESSMENT_TOOL_QUALIFICATION_BYTES_MISMATCH" }
        require(resultToolBytes.contentEquals(authoritativeToolBytes)) { "STATIC_ASSESSMENT_TOOL_RESULT_BYTES_MISMATCH" }
        require(outcome == "PASS") { "STATIC_ASSESSMENT_OUTCOME_NOT_PASS" }
        val staticTool = StrictJson.parseObject(resultToolBytes)
        val redaction = mapOf(
            "applied_rule_ids" to emptyList<String>(),
            "artifact_sha256" to request.getValue("artifact_sha256"),
            "outcome" to "PASS",
            "policy_sha256" to stringValue(staticTool["policy_sha256"], "MOBSF_POLICY_DIGEST"),
            "profile_id" to "onboarding-synthetic-v1",
            "raw_report_sha256" to sha256("NONDEPLOYABLE_G1_SEMANTIC_SELF_TEST_ONLY:RAW_MOBSF_REPORT".encodeToByteArray()),
            "removed_value_sha256" to emptyList<String>(),
            "run_id" to context.runId,
            "schema_version" to 1,
        )
        val result = validateArtifact(
            adversary.normalizedResult(mapOf(
                "allowlist_matches" to emptyList<String>(),
                "artifact_id" to request.getValue("artifact_id"),
                "artifact_sha256" to request.getValue("artifact_sha256"),
                "assessed_at" to request.getValue("assessed_at"),
                "assessment_request_sha256" to sha256(StrictJson.canonicalBytes(request)),
                "counts" to mapOf("ALLOWLISTED" to 0, "CRITICAL" to 0, "HIGH" to 0, "INFO" to 0, "LOW" to 0, "MEDIUM" to 0, "UNKNOWN" to 0),
                "execution_overlay" to request.getValue("execution_overlay"),
                "findings" to emptyList<Map<String, Any?>>(),
                "outcome" to "PASS",
                "platform" to request.getValue("platform"),
                "profile_id" to request.getValue("profile_id"),
                "qualification_lock_sha256" to request.getValue("qualification_lock_sha256"),
                "redaction_evidence_sha256" to sha256(StrictJson.canonicalBytes(redaction)),
                "run_id" to request.getValue("run_id"),
                "schema_version" to 1,
                "static_assessment_tool" to staticTool,
                "toolchains_lock_sha256" to request.getValue("toolchains_lock_sha256"),
                "trusted_time_proof_jws_sha256" to request.getValue("trusted_time_proof_jws_sha256"),
            )),
            context.repositoryRoot.resolve(resultSchema),
            "MOBILE_STATIC_ASSESSMENT_RESULT",
        )
        trace += ProducerStage.IOS_DSSE_QUALIFICATION_RESULT
        val payload = validateArtifact(
            adversary.qualificationPayload(mapOf(
                "cleanup_evidence_sha256" to fixtureDigest("cleanup"),
                "code_objects" to listOf(mapOf(
                    "code_directory_sha256" to fixtureDigest("code-directory"),
                    "code_signature_superblob_sha256" to fixtureDigest("superblob"),
                    "effective_entitlements_sha256" to fixtureDigest("entitlements"),
                    "leaf_certificate_der_sha256" to fixtureDigest("leaf-certificate"),
                    "relative_path" to "Payload/BGOpenWallet.app",
                )),
                "execution_overlay" to "SYNTHETIC_E2E_V1",
                "exported_ipa_sha256" to sha256(context.artifactBytes),
                "input_lock_sha256" to sha256(context.qualificationInputBytes),
                "install_test_evidence_sha256" to fixtureDigest("install-test"),
                "outcome" to "PASS",
                "profile_id" to "onboarding-synthetic-v1",
                "qualified_at" to context.assessedAt,
                "qualified_device_id_sha256" to fixtureDigest("qualified-device"),
                "release_run_context_lock_sha256" to fixtureDigest("release-run-context"),
                "run_id" to context.runId,
                "schema_version" to 1,
                "source_commit" to context.sourceCommit,
                "static_assessment_result_sha256" to sha256(StrictJson.canonicalBytes(result)),
                "trusted_time_proof_jws_sha256" to sha256(context.trustedTimeProofBytes),
                "unsigned_archive_sha256" to fixtureDigest("unsigned-archive"),
            )),
            context.repositoryRoot.resolve(qualificationSchema),
            "IOS_QUALIFICATION_RESULT",
        )
        val payloadBytes = StrictJson.canonicalBytes(payload)
        val payloadType = "application/vnd.bg-open-wallet.ios-qualification-result.v1+jcs"
        val generator = KeyPairGenerator.getInstance("EC"); generator.initialize(ECGenParameterSpec("secp256r1")); val key = generator.generateKeyPair()
        val pae = "DSSEv1 ${payloadType.encodeToByteArray().size} $payloadType ${payloadBytes.size} ".encodeToByteArray() + payloadBytes
        val signer = Signature.getInstance("SHA256withECDSAinP1363Format"); signer.initSign(key.private); signer.update(pae); val sig = signer.sign()
        val dsse = mapOf("payload" to Base64.getEncoder().encodeToString(payloadBytes), "payloadType" to payloadType, "signatures" to listOf(mapOf("keyid" to "NONDEPLOYABLE-FIXTURE", "sig" to Base64.getEncoder().encodeToString(sig))))
        val verifier = Signature.getInstance("SHA256withECDSAinP1363Format"); verifier.initVerify(key.public); verifier.update(pae); require(verifier.verify(sig)) { "DSSE_FIXTURE_SIGNATURE_INVALID" }
        trace += ProducerStage.NATIVE_EVIDENCE
        val native = mapOf("qualification_result_dsse_sha256" to sha256(StrictJson.canonicalBytes(dsse)), "scope" to "NONDEPLOYABLE_G1_SEMANTIC_SELF_TEST_ONLY")
        require(native.keys == setOf("qualification_result_dsse_sha256", "scope") && native["qualification_result_dsse_sha256"] == sha256(StrictJson.canonicalBytes(dsse))) {
            "NATIVE_EVIDENCE_RESULT_BINDING"
        }
        return MobSfOutput(request, redaction, result, payload, dsse, native)
    }

    private fun validateArtifact(value: Map<String, Any?>, schemaPath: Path, identity: String): Map<String, Any?> =
        CanonicalArtifactValidator.validate(StrictJson.canonicalBytes(value), Files.readAllBytes(schemaPath), identity)

    private fun fixtureDigest(label: String): String =
        sha256("NONDEPLOYABLE_G1_SEMANTIC_SELF_TEST_ONLY:$label".encodeToByteArray())
}
