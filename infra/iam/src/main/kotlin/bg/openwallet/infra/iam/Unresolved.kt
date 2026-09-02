package bg.openwallet.infra.iam

import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyFactory
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import java.time.Instant
import java.util.Base64

internal enum class TriggerKind { ARTIFACT, EXECUTION_EVIDENCE }

internal data class UnresolvedOracle(
    val oracle: String,
    val criteria: Set<String>,
    val missingConsumer: String,
    val triggerKind: TriggerKind,
    val triggerTarget: String,
    val triggerSelector: String,
    val reason: String,
)

internal enum class GovernanceAdmission(val rejection: String) {
    EXTERNAL_CONSUMER_CLAIM("UNRESOLVED_QUALIFICATION_EXTERNAL_CONSUMER_CLAIM"),
    RELEASE_AGGREGATION("UNRESOLVED_QUALIFICATION_RELEASE_AGGREGATION"),
    PASS_CLAIM("UNRESOLVED_QUALIFICATION_PASS_CLAIM"),
}

internal object UnresolvedQualification {
    private val headers = listOf(
        "oracle", "criteria", "state", "missing_consumer", "owner_task", "trigger_kind",
        "trigger_target", "trigger_selector", "reason",
    )
    private val required = setOf(
        "PAM_SESSION_PROXY_PIN", "PAM_REFUSAL_RUN", "HUMAN_APPROVER_AUTHORITY",
        "APPROVAL_REFUSAL_RUN", "BREAK_GLASS_REVIEW_RUN", "RFC6962_VERIFIER_PIN",
        "RFC6962_TAMPER_RUN",
    )
    private val pinConsumers = mapOf(
        "PAM_SESSION_PROXY" to "APACHE_GUACAMOLE_PAM_SESSION_PROXY",
        "HUMAN_APPROVER_AUTHORITY" to "EXTERNAL_HUMAN_APPROVER_AUTHORITY",
        "RFC6962_INDEPENDENT_VERIFIER" to "INDEPENDENT_NON_PROJECT_RFC6962_VERIFIER",
    )
    private val targets = mapOf(
        "PAM_SESSION_PROXY_PIN" to "infra/iam/qualification/pam-session-proxy-pin.jcs.json",
        "PAM_REFUSAL_RUN" to "infra/iam/qualification/pam-refusal-run.jcs.json",
        "HUMAN_APPROVER_AUTHORITY" to "infra/iam/qualification/human-approver-authority-pin.jcs.json",
        "APPROVAL_REFUSAL_RUN" to "infra/iam/qualification/approval-refusal-run.jcs.json",
        "BREAK_GLASS_REVIEW_RUN" to "infra/iam/qualification/break-glass-review-run.jcs.json",
        "RFC6962_VERIFIER_PIN" to "infra/iam/qualification/rfc6962-verifier-pin.jcs.json",
        "RFC6962_TAMPER_RUN" to "infra/iam/qualification/rfc6962-tamper-run.jcs.json",
    )

    fun load(module: Path, repositoryRoot: Path = Canon.root): List<UnresolvedOracle> {
        val path = module.resolve("unresolved-qualification.tsv")
        val lines = Files.readAllLines(path)
        require(lines.isNotEmpty() && lines.first().split('\t') == headers) { "UNRESOLVED_LEDGER_HEADERS" }
        require(lines.none { it.endsWith(' ') || it.endsWith('\t') }) { "UNRESOLVED_LEDGER_TRAILING_WHITESPACE" }
        val rows = lines.drop(1).filter(String::isNotBlank).mapIndexed { index, line ->
            val values = line.split('\t')
            require(values.size == headers.size && values.all(String::isNotBlank)) { "UNRESOLVED_LEDGER_ROW:${index + 2}" }
            val row = headers.zip(values).toMap()
            val oracle = row.getValue("oracle")
            require(row.getValue("state") == "UNRESOLVED_QUALIFICATION") { "UNRESOLVED_STATE:$oracle" }
            require(row.getValue("owner_task") == "BGOW-001.56") { "UNRESOLVED_OWNER:$oracle" }
            val kind = runCatching { TriggerKind.valueOf(row.getValue("trigger_kind")) }
                .getOrElse { error("UNRESOLVED_TRIGGER_KIND:$oracle") }
            require(targets[oracle] == row.getValue("trigger_target")) { "UNRESOLVED_TRIGGER_BINDING:$oracle" }
            UnresolvedOracle(
                oracle, row.getValue("criteria").split(',').toSet(), row.getValue("missing_consumer"), kind,
                row.getValue("trigger_target"), row.getValue("trigger_selector"), row.getValue("reason"),
            )
        }
        require(rows.map { it.oracle }.toSet().containsAll(required)) { "UNRESOLVED_REQUIRED_ORACLE" }
        require(rows.map { it.oracle }.distinct().size == rows.size) { "UNRESOLVED_DUPLICATE_ORACLE" }
        require(rows.map { it.triggerTarget }.distinct().size == rows.size) { "UNRESOLVED_TRIGGER_TARGET_REUSED" }
        return rows.filterNot { resolved(it, repositoryRoot, module.resolve("qualification-authorities.jcs.json")) }
    }

    fun admit(unresolved: List<UnresolvedOracle>, operation: GovernanceAdmission) {
        require(unresolved.isEmpty()) { operation.rejection + ":" + unresolved.first().reason }
    }

    fun verifyExecutionEvidence(
        path: Path,
        authorityPath: Path,
        expectedOracle: String,
        expectedConsumer: String,
        expectedOperation: String,
    ): Pair<Boolean, String> {
        val authorities = parseAuthorities(authorityPath)
        if (authorities.isEmpty()) return false to "execution-evidence no authority configured"
        if (!Files.isRegularFile(path) || Files.isSymbolicLink(path)) return false to "execution-evidence absent"
        val match = Regex("^\\{\"key_id\":\"([^\"]+)\",\"payload\":\"([A-Za-z0-9+/=]+)\",\"signature\":\"([A-Za-z0-9+/=]+)\"}$")
            .matchEntire(Files.readString(path)) ?: return false to "execution-evidence envelope invalid"
        val key = authorities[match.groupValues[1]] ?: return false to "execution-evidence authority unknown"
        val payload = runCatching { Base64.getDecoder().decode(match.groupValues[2]) }.getOrNull()
            ?: return false to "execution-evidence payload invalid"
        val signature = runCatching { Base64.getDecoder().decode(match.groupValues[3]) }.getOrNull()
            ?: return false to "execution-evidence signature invalid"
        val verifier = Signature.getInstance("SHA256withECDSA")
        verifier.initVerify(key)
        verifier.update(payload)
        if (!verifier.verify(signature)) return false to "execution-evidence signature verification failed"
        val text = payload.toString(Charsets.UTF_8)
        val payloadPattern = Regex(
            "^\\{\"consumer\":\"${Regex.escape(expectedConsumer)}\",\"executed_at\":\"([^\"]+)\"," +
                "\"input_digest\":\"[0-9a-f]{64}\",\"operation\":\"${Regex.escape(expectedOperation)}\"," +
                "\"oracle\":\"${Regex.escape(expectedOracle)}\",\"outcome\":\"REFUSED\"}$",
        )
        val payloadMatch = payloadPattern.matchEntire(text)
            ?: return false to "execution-evidence payload binding failed"
        val executedAt = runCatching { Instant.parse(payloadMatch.groupValues[1]) }.getOrNull()
            ?: return false to "execution-evidence executed_at invalid"
        if (executedAt.toString() != payloadMatch.groupValues[1]) {
            return false to "execution-evidence executed_at noncanonical"
        }
        return true to "verified"
    }

    private fun resolved(row: UnresolvedOracle, repositoryRoot: Path, authorityPath: Path): Boolean {
        val target = repositoryRoot.resolve(row.triggerTarget).normalize()
        require(target.startsWith(repositoryRoot.normalize())) { "UNRESOLVED_TRIGGER_OUTSIDE_REPOSITORY:${row.oracle}" }
        return when (row.triggerKind) {
            TriggerKind.ARTIFACT -> {
                val consumer = pinConsumers[row.triggerSelector]
                    ?: error("UNRESOLVED_ARTIFACT_SELECTOR:${row.oracle}")
                Files.isRegularFile(target) && !Files.isSymbolicLink(target) &&
                    Files.readString(target) == "{\"consumer\":\"$consumer\",\"oracle\":\"${row.oracle}\",\"status\":\"ACCEPTED\"}"
            }
            TriggerKind.EXECUTION_EVIDENCE -> verifyExecutionEvidence(
                target, authorityPath, row.oracle, row.missingConsumer, row.oracle,
            ).first
        }
    }

    private fun parseAuthorities(path: Path): Map<String, java.security.PublicKey> {
        if (!Files.isRegularFile(path) || Files.isSymbolicLink(path)) return emptyMap()
        val text = Files.readString(path)
        if (text == "{\"authorities\":[]}") return emptyMap()
        val outer = Regex("^\\{\"authorities\":\\[(.*)]}$").matchEntire(text) ?: return emptyMap()
        if (outer.groupValues[1].isBlank()) return emptyMap()
        val rows = outer.groupValues[1].split("},{").mapIndexed { index, value ->
            when (index) {
                0 -> value
                else -> "{$value"
            }.let { if (index == outer.groupValues[1].split("},{").lastIndex) it else "$it}" }
        }
        return rows.associate { raw ->
            val normalized = if (raw.startsWith('{')) raw else "{$raw"
            val objectText = if (normalized.endsWith('}')) normalized else "$normalized}"
            val match = Regex("^\\{\"key_id\":\"([^\"]+)\",\"spki_der\":\"([A-Za-z0-9+/=]+)\"}$")
                .matchEntire(objectText) ?: error("QUALIFICATION_AUTHORITY_FORMAT")
            val publicKey = KeyFactory.getInstance("EC").generatePublic(
                X509EncodedKeySpec(Base64.getDecoder().decode(match.groupValues[2])),
            )
            match.groupValues[1] to publicKey
        }
    }
}
