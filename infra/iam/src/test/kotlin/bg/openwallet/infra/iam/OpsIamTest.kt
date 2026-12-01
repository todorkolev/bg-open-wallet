package bg.openwallet.infra.iam

import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.time.Instant
import java.util.Base64
import kotlin.io.path.createDirectories

private data class Regression(val name: String, val body: () -> Unit)

private fun checkThat(value: Boolean, reason: String) {
    if (!value) error(reason)
}

private inline fun expectFailure(reason: String, label: String, body: () -> Unit) {
    val failure = runCatching(body).exceptionOrNull() ?: error("$label:DID_NOT_FAIL")
    checkThat(reason in (failure.message ?: ""), "$label:${failure.message}")
}

private fun identity(id: String, role: HumanRole, expiresAt: Instant) = HumanIdentity(
    id, role, "1".repeat(64), "2".repeat(64), expiresAt,
)

private data class Fixture(
    val now: Instant,
    val request: PrivilegedRequest,
    val approval: Approval,
)

private fun fixture(): Fixture {
    val now = Instant.parse("2026-08-08T10:00:00Z")
    val change = "destroy opaque key version key-7".toByteArray()
    val request = PrivilegedRequest(
        "action-000000000000001", identity("maker-0000000000000001", HumanRole.MAKER, now.plusSeconds(600)),
        "DESTROY_KEY_VERSION", "key-version/key-7", change, now,
    )
    return Fixture(
        now,
        request,
        Approval(
            request.actionId, identity("checker-00000000000001", HumanRole.CHECKER, now.plusSeconds(600)),
            request.action, request.resourceScope, Canon.hex(Canon.sha256(change)), now.plusSeconds(300),
        ),
    )
}

private fun keyPair(): KeyPair = KeyPairGenerator.getInstance("EC").run {
    initialize(ECGenParameterSpec("secp256r1"))
    generateKeyPair()
}

private fun scratch(name: String, body: (Path) -> Unit) {
    val path = Path.of(
        System.getProperty("user.home"), "bgow-scratch", "bgow-056", "scratch", "ops-iam-tests", name,
    )
    if (Files.exists(path)) Files.walk(path).sorted(Comparator.reverseOrder()).forEach(Files::delete)
    path.createDirectories()
    try {
        body(path)
    } finally {
        if (Files.exists(path)) Files.walk(path).sorted(Comparator.reverseOrder()).forEach(Files::delete)
    }
}

private fun installLedger(root: Path) {
    root.resolve("infra/iam").createDirectories()
    Files.copy(Canon.module.resolve("unresolved-qualification.tsv"), root.resolve("infra/iam/unresolved-qualification.tsv"))
    Files.copy(Canon.module.resolve("qualification-authorities.jcs.json"), root.resolve("infra/iam/qualification-authorities.jcs.json"))
}

private fun writeAuthority(path: Path, id: String, publicKey: ECPublicKey) {
    Files.writeString(
        path,
        "{\"authorities\":[{\"key_id\":\"$id\",\"spki_der\":\"${Base64.getEncoder().encodeToString(publicKey.encoded)}\"}]}",
    )
}

private fun writeReceipt(
    path: Path,
    oracle: String,
    consumer: String,
    operation: String,
    keyId: String,
    signer: KeyPair,
) {
    val payload = (
        "{\"consumer\":\"$consumer\",\"executed_at\":\"2026-08-08T10:00:00Z\"," +
            "\"input_digest\":\"${"a".repeat(64)}\",\"operation\":\"$operation\"," +
            "\"oracle\":\"$oracle\",\"outcome\":\"REFUSED\"}"
        ).toByteArray()
    val signature = Signature.getInstance("SHA256withECDSA").run {
        initSign(signer.private)
        update(payload)
        sign()
    }
    path.parent.createDirectories()
    Files.writeString(
        path,
        "{\"key_id\":\"$keyId\",\"payload\":\"${Base64.getEncoder().encodeToString(payload)}\"," +
            "\"signature\":\"${Base64.getEncoder().encodeToString(signature)}\"}",
    )
}

private val regressions: List<Regression> = listOf(
    Regression("full-workforce-closed-catalogue-and-module-scope", ::workforceCatalogueAndScope),
    Regression("full-workforce-registrar-four-eyes", ::workforceFourEyes),
    Regression("full-workforce-fresh-webauthn", ::workforceMfa),
    Regression("canon-contract-and-state-schema-bind-the-execution-model") {
        Canon.verifyContractSources()
        scratch("canon-corruption") { root ->
            val contractDir = root.resolve("packages/contracts/iam/v1").also(Path::createDirectories)
            Files.copy(Canon.root.resolve("packages/contracts/iam/v1/contract-model.json"), contractDir.resolve("contract-model.json"))
            Files.copy(Canon.root.resolve("packages/contracts/iam/v1/state.schema.json"), contractDir.resolve("state.schema.json"))
            val path = contractDir.resolve("contract-model.json")
            Files.writeString(path, Files.readString(path).replace("CTR-035", "CTR-999"))
            expectFailure("CTR035_CONTRACT_ID", "CORRUPTED_CANON_CONSTANT") { Canon.verifyContractSources(root) }
        }
    },
    Regression("ctr035-governance-executes-exact-approved-change") {
        val value = fixture()
        val records = GovernanceEngine().execute(value.request, value.approval, value.now.plusSeconds(1))
        checkThat(records.map { it.state } == listOf(
            PrivilegedState.AUTHENTICATED, PrivilegedState.APPROVAL_PENDING, PrivilegedState.AUTHORIZED,
        ), "CTR035_STATE_SEQUENCE")
        checkThat(records.all { it.exactChangeDigest == Canon.hex(Canon.sha256(value.request.exactChange)) }, "CTR035_CHANGE_BINDING")
        checkThat(records.drop(1).all { it.previousRecordDigest != "0".repeat(64) }, "CTR035_AUDIT_CHAIN")
    },
    Regression("unscoped-missing-same-person-and-expired-approval-refuse") {
        val value = fixture()
        expectFailure("IAM_APPROVAL_MISSING", "MISSING_APPROVER") {
            GovernanceEngine().execute(value.request, null, value.now)
        }
        expectFailure("IAM_MAKER_CHECKER_SAME", "SAME_APPROVER") {
            GovernanceEngine().execute(
                value.request,
                value.approval.copy(checker = value.request.maker.copy(role = HumanRole.CHECKER)),
                value.now,
            )
        }
        expectFailure("IAM_APPROVAL_UNSCOPED_RESOURCE", "UNSCOPED_APPROVAL") {
            GovernanceEngine().execute(value.request, value.approval.copy(approvedScope = "key-version/*"), value.now)
        }
        expectFailure("IAM_APPROVAL_ACTION_MISMATCH", "WRONG_ACTION_ID") {
            GovernanceEngine().execute(value.request, value.approval.copy(actionId = "action-000000000000002"), value.now)
        }
        expectFailure("IAM_APPROVAL_UNSCOPED_ACTION", "UNSCOPED_ACTION") {
            GovernanceEngine().execute(value.request, value.approval.copy(approvedAction = "DESTROY_ALL_KEYS"), value.now)
        }
        expectFailure("IAM_APPROVAL_CHANGE_MISMATCH", "WRONG_CHANGE_DIGEST") {
            GovernanceEngine().execute(value.request, value.approval.copy(exactChangeDigest = "3".repeat(64)), value.now)
        }
        expectFailure("IAM_APPROVAL_EXPIRED", "EXPIRED_APPROVAL") {
            GovernanceEngine().execute(value.request, value.approval.copy(expiresAt = value.now), value.now)
        }
    },
    Regression("break-glass-expiry-and-review-transitions-are-binding") {
        val value = fixture()
        val grant = BreakGlassGrant(
            "break-glass-0000000001", value.request.maker, "incident-0000000000001", value.request.action,
            value.request.resourceScope, value.request.exactChange, value.now.plusSeconds(60),
            value.now.plusSeconds(600), "auditor-00000000000001",
        )
        val engine = GovernanceEngine()
        expectFailure("IAM_BREAK_GLASS_NOT_ACTIVE", "REVIEW_WITHOUT_ACTIVATION") {
            GovernanceEngine().expireAndReview(
                grant, identity(grant.reviewerId, HumanRole.AUDITOR, value.now.plusSeconds(900)), value.now.plusSeconds(61),
            )
        }
        checkThat(engine.activateBreakGlass(grant, value.now).state == PrivilegedState.BREAK_GLASS_ACTIVE, "BREAK_GLASS_ACTIVATION")
        expectFailure("IAM_BREAK_GLASS_NOT_EXPIRED", "EARLY_REVIEW") {
            engine.expireAndReview(grant, identity(grant.reviewerId, HumanRole.AUDITOR, value.now.plusSeconds(900)), value.now.plusSeconds(30))
        }
        expectFailure("IAM_BREAK_GLASS_REVIEW_MISSING", "MISSING_REVIEW") {
            engine.expireAndReview(grant, null, value.now.plusSeconds(61))
        }
        expectFailure("IAM_ROLE_DENIED", "NON_AUDITOR_REVIEW") {
            engine.expireAndReview(
                grant, identity(grant.reviewerId, HumanRole.CHECKER, value.now.plusSeconds(900)), value.now.plusSeconds(61),
            )
        }
        expectFailure("IAM_BREAK_GLASS_NOT_ACTIVE", "MUTATED_GRANT_REVIEW") {
            engine.expireAndReview(
                grant.copy(resourceScope = "key-version/key-8"),
                identity(grant.reviewerId, HumanRole.AUDITOR, value.now.plusSeconds(900)),
                value.now.plusSeconds(61),
            )
        }
        val reviewed = engine.expireAndReview(
            grant, identity(grant.reviewerId, HumanRole.AUDITOR, value.now.plusSeconds(900)), value.now.plusSeconds(61),
        )
        checkThat(reviewed.map { it.state } == listOf(PrivilegedState.BREAK_GLASS_EXPIRED, PrivilegedState.REVIEWED), "BREAK_GLASS_REVIEW_SEQUENCE")
        expectFailure("IAM_BREAK_GLASS_NOT_ACTIVE", "DUPLICATE_REVIEW") {
            engine.expireAndReview(
                grant, identity(grant.reviewerId, HumanRole.AUDITOR, value.now.plusSeconds(900)), value.now.plusSeconds(61),
            )
        }
        expectFailure("IAM_BREAK_GLASS_EXPIRED", "EXPIRED_ACTIVATION") {
            GovernanceEngine().activateBreakGlass(grant, grant.expiresAt)
        }
    },
    Regression("governance-control-char-rejection-rfc8785-escaping-and-binding-injectivity") {
        val value = fixture()
        val badChars = listOf("\u0000", "\u0007", "\b", "\t", "\n", "\u000c", "\r", "\u001f", "\u007f")
        for (ctrl in badChars) {
            val badAction = "DESTROY${ctrl}KEY"
            val badScope = "key-version/${ctrl}7"
            expectFailure("IAM_ACTION_INVALID", "EXECUTE_CTRL_ACTION:${ctrl.first().code}") {
                GovernanceEngine().execute(
                    value.request.copy(action = badAction),
                    value.approval.copy(approvedAction = badAction),
                    value.now,
                )
            }
            expectFailure("IAM_ACTION_INVALID", "EXECUTE_CTRL_SCOPE:${ctrl.first().code}") {
                GovernanceEngine().execute(
                    value.request.copy(resourceScope = badScope),
                    value.approval.copy(approvedScope = badScope),
                    value.now,
                )
            }
            val baseGrant = BreakGlassGrant(
                "break-glass-0000000002", value.request.maker, "incident-0000000000002",
                value.request.action, value.request.resourceScope, value.request.exactChange,
                value.now.plusSeconds(60), value.now.plusSeconds(600), "auditor-00000000000001",
            )
            expectFailure("IAM_ACTION_INVALID", "BREAK_GLASS_CTRL_ACTION:${ctrl.first().code}") {
                GovernanceEngine().activateBreakGlass(baseGrant.copy(action = badAction), value.now)
            }
            expectFailure("IAM_ACTION_INVALID", "BREAK_GLASS_CTRL_SCOPE:${ctrl.first().code}") {
                GovernanceEngine().activateBreakGlass(baseGrant.copy(resourceScope = badScope), value.now)
            }
        }

        // RFC 8785 control-character escaping in AuditRecord.canonicalBytes().
        val escaped = AuditRecord(
            sequence = 1,
            state = PrivilegedState.AUTHORIZED,
            actionId = "action-000000000000001",
            principalId = "maker-0000000000000001",
            action = "a\"b\\c\u0000\b\t\n\u000c\r\u001f",
            scope = "scope\u0001\u000e",
            exactChangeDigest = "0".repeat(64),
            previousRecordDigest = "0".repeat(64),
        ).canonicalBytes()
        checkThat(escaped.none { (it.toInt() and 0xff) <= 0x1f }, "AUDIT_RECORD_RAW_CONTROL_BYTE")
        val json = escaped.toString(Charsets.UTF_8)
        checkThat("\"action\":\"a\\\"b\\\\c\\u0000\\b\\t\\n\\f\\r\\u001f\"" in json, "AUDIT_RECORD_RFC8785_ACTION:$json")
        checkThat("\"scope\":\"scope\\u0001\\u000e\"" in json, "AUDIT_RECORD_RFC8785_SCOPE:$json")

        // Length-prefixed breakGlassBinding eliminates NUL-delimiter collisions.
        val engine = GovernanceEngine()
        val g1 = BreakGlassGrant(
            "break-glass-0000000003", value.request.maker, "incident-0000000000003",
            "A\u0000B", "C", value.request.exactChange,
            value.now.plusSeconds(60), value.now.plusSeconds(600), "auditor-00000000000001",
        )
        val g2 = g1.copy(action = "A", resourceScope = "B\u0000C")
        checkThat(engine.breakGlassBinding(g1) != engine.breakGlassBinding(g2), "BREAK_GLASS_NUL_COLLISION")
    },
    Regression("rfc6962-log-inclusion-and-c2sp-checkpoint-are-real") {
        checkThat(
            Canon.hex(Rfc6962Log.leafHash("a".toByteArray())) ==
                "022a6979e6dab7aa5ae4c3e5e45f7e977112a7e63593820dbec1ec738a24f93c",
            "RFC6962_LEAF_VECTOR",
        )
        checkThat(
            Canon.hex(Rfc6962Log.root(listOf("a", "b", "c").map { it.toByteArray() })) ==
                "36642e73c2540ab121e3a6bf9545b0a24982cd830eb13d3cd19de3ce6c021ec1",
            "RFC6962_TREE_VECTOR",
        )
        val value = fixture()
        val records = GovernanceEngine().execute(value.request, value.approval, value.now).map(AuditRecord::canonicalBytes)
        val root = Rfc6962Log.root(records)
        records.indices.forEach { index ->
            checkThat(Rfc6962Log.verifyInclusion(records[index], index, records.size, Rfc6962Log.inclusionProof(records, index), root), "RFC6962_INCLUSION:$index")
        }
        val signingKey = keyPair()
        val checkpoint = C2spCheckpointBuilder.sign("bg-open-wallet.test/iam-audit", records, "iam-audit.test/checkpoint", signingKey)
        checkThat(C2spCheckpointBuilder.verify(checkpoint, "iam-audit.test/checkpoint", signingKey.public), "C2SP_CHECKPOINT_VERIFY")
        checkThat(!C2spCheckpointBuilder.verify(checkpoint, "iam-audit.test/checkpoint", keyPair().public), "C2SP_WRONG_KEY_ACCEPTED")
        checkThat(
            !C2spCheckpointBuilder.verify(
                checkpoint.copy(noteText = checkpoint.noteText + byteArrayOf(0x20)),
                "iam-audit.test/checkpoint",
                signingKey.public,
            ),
            "C2SP_DETACHED_NOTE_TEXT_ACCEPTED",
        )
        checkThat(
            !C2spCheckpointBuilder.verify(
                checkpoint.copy(signedNote = checkpoint.signedNote + "— attacker AAAAAAAA\n".toByteArray(Charsets.UTF_8)),
                "iam-audit.test/checkpoint",
                signingKey.public,
            ),
            "C2SP_TRAILING_LINE_ACCEPTED",
        )
        checkThat(
            !C2spCheckpointBuilder.verify(
                checkpoint.copy(signedNote = checkpoint.signedNote + "trailing-garbage".toByteArray(Charsets.UTF_8)),
                "iam-audit.test/checkpoint",
                signingKey.public,
            ),
            "C2SP_TRAILING_TEXT_ACCEPTED",
        )
        val keyId = Canon.sha256(signingKey.public.encoded).copyOfRange(0, 4)
        val malformedEnvelope = byteArrayOf(0x02) + keyId + byteArrayOf(0x00, 0x01, 0x02)
        val malformedLine = "— iam-audit.test/checkpoint ${Base64.getEncoder().encodeToString(malformedEnvelope)}\n"
            .toByteArray(Charsets.UTF_8)
        checkThat(
            !C2spCheckpointBuilder.verify(
                checkpoint.copy(signedNote = checkpoint.noteText + malformedLine),
                "iam-audit.test/checkpoint",
                signingKey.public,
            ),
            "C2SP_MALFORMED_DER_ACCEPTED_OR_THREW",
        )
    },
    Regression("interior-record-edit-breaks-rfc6962-binding") {
        val value = fixture()
        val records = GovernanceEngine().execute(value.request, value.approval, value.now).map(AuditRecord::canonicalBytes)
        val root = Rfc6962Log.root(records)
        val mutated = records.toMutableList().also { it[1] = it[1] + byteArrayOf(0x20) }
        checkThat(!Rfc6962Log.root(mutated).contentEquals(root), "RFC6962_INTERIOR_MUTATION_ROOT_UNCHANGED")
        checkThat(
            !Rfc6962Log.verifyInclusion(mutated[1], 1, records.size, Rfc6962Log.inclusionProof(records, 1), root),
            "RFC6962_INTERIOR_MUTATION_ADMITTED",
        )
    },
    Regression("unresolved-ledger-triggers-derive-from-own-missing-input") {
        val rows = UnresolvedQualification.load(Canon.module)
        checkThat(rows.size == 7, "UNRESOLVED_ROW_COUNT")
        checkThat(rows.map { it.triggerTarget }.distinct().size == rows.size, "UNRESOLVED_SHARED_TARGET")
        checkThat(rows.filter { it.triggerKind == TriggerKind.EXECUTION_EVIDENCE }.all { it.triggerTarget.endsWith("-run.jcs.json") }, "EXECUTION_TRIGGER_NOT_RUN_EVIDENCE")
        checkThat(rows.filter { it.triggerKind == TriggerKind.ARTIFACT }.all { it.triggerTarget.endsWith("-pin.jcs.json") }, "ARTIFACT_TRIGGER_NOT_PIN")
        scratch("trigger-kinds") { root ->
            installLedger(root)
            val module = root.resolve("infra/iam")
            val unrelated = root.resolve("unrelated-bin/guacamole").also { it.parent.createDirectories() }
            Files.writeString(unrelated, "not a qualification trigger")
            checkThat(UnresolvedQualification.load(module, root).size == 7, "UNRELATED_EXECUTABLE_RESOLVED_ROW")

            val pamPin = root.resolve("infra/iam/qualification/pam-session-proxy-pin.jcs.json")
            pamPin.parent.createDirectories()
            Files.writeString(
                pamPin,
                "{\"consumer\":\"APACHE_GUACAMOLE_PAM_SESSION_PROXY\",\"oracle\":\"PAM_SESSION_PROXY_PIN\",\"status\":\"ACCEPTED\"}",
            )
            val afterPin = UnresolvedQualification.load(module, root)
            checkThat(afterPin.size == 6 && afterPin.none { it.oracle == "PAM_SESSION_PROXY_PIN" }, "OWN_ARTIFACT_TRIGGER_DID_NOT_RESOLVE")
            checkThat(afterPin.any { it.oracle == "PAM_REFUSAL_RUN" }, "ARTIFACT_TRIGGER_RESOLVED_EXECUTION_ROW")

            val executionTarget = root.resolve("infra/iam/qualification/pam-refusal-run.jcs.json")
            Files.writeString(
                executionTarget,
                "{\"consumer\":\"APACHE_GUACAMOLE_PAM_SESSION_PROXY\",\"oracle\":\"PAM_REFUSAL_RUN\",\"status\":\"ACCEPTED\"}",
            )
            checkThat(
                UnresolvedQualification.load(module, root).any { it.oracle == "PAM_REFUSAL_RUN" },
                "NON_EXECUTION_ARTIFACT_RESOLVED_EXECUTION_ROW",
            )
            val ledger = module.resolve("unresolved-qualification.tsv")
            Files.writeString(
                ledger,
                Files.readString(ledger).replace(
                    "infra/iam/qualification/rfc6962-tamper-run.jcs.json",
                    "infra/iam/qualification/pam-refusal-run.jcs.json",
                ),
            )
            expectFailure("UNRESOLVED_TRIGGER_BINDING:RFC6962_TAMPER_RUN", "TRIGGER_TARGET_DRIFT") {
                UnresolvedQualification.load(module, root)
            }
        }
    },
    Regression("signed-execution-evidence-has-independent-authority-success-and-wrong-key-failure") {
        scratch("receipt-authority") { root ->
            installLedger(root)
            val authority = keyPair()
            val keyId = "TEST_ONLY_IAM_AUTHORITY"
            val authorityPath = root.resolve("infra/iam/qualification-authorities.jcs.json")
            writeAuthority(authorityPath, keyId, authority.public as ECPublicKey)
            val receipt = root.resolve("infra/iam/qualification/pam-refusal-run.jcs.json")
            val row = UnresolvedQualification.load(root.resolve("infra/iam"), root).single { it.oracle == "PAM_REFUSAL_RUN" }
            writeReceipt(receipt, row.oracle, row.missingConsumer, row.oracle, keyId, authority)
            val valid = UnresolvedQualification.verifyExecutionEvidence(
                receipt, authorityPath, row.oracle, row.missingConsumer, row.oracle,
            )
            checkThat(valid.first, "VALID_AUTHORITY_RECEIPT:${valid.second}")
            val resolved = UnresolvedQualification.load(root.resolve("infra/iam"), root)
            checkThat(resolved.size == 6 && resolved.none { it.oracle == row.oracle }, "VALID_RECEIPT_DID_NOT_RESOLVE_OWN_ROW")
            writeReceipt(receipt, row.oracle, row.missingConsumer, row.oracle, keyId, keyPair())
            val wrong = UnresolvedQualification.verifyExecutionEvidence(
                receipt, authorityPath, row.oracle, row.missingConsumer, row.oracle,
            )
            checkThat(!wrong.first && "signature verification failed" in wrong.second, "WRONG_KEY_REASON:${wrong.second}")
            checkThat(UnresolvedQualification.load(root.resolve("infra/iam"), root).any { it.oracle == row.oracle }, "WRONG_KEY_RESOLVED_ROW")
        }
    },
    Regression("shipped-empty-authority-keeps-execution-evidence-unresolved") {
        scratch("empty-authority") { root ->
            installLedger(root)
            val row = UnresolvedQualification.load(root.resolve("infra/iam"), root).single { it.oracle == "PAM_REFUSAL_RUN" }
            val receipt = root.resolve("infra/iam/qualification/pam-refusal-run.jcs.json")
            writeReceipt(receipt, row.oracle, row.missingConsumer, row.oracle, "UNTRUSTED", keyPair())
            val result = UnresolvedQualification.verifyExecutionEvidence(
                receipt, root.resolve("infra/iam/qualification-authorities.jcs.json"),
                row.oracle, row.missingConsumer, row.oracle,
            )
            checkThat(!result.first && result.second == "execution-evidence no authority configured", "EMPTY_AUTHORITY_REASON:${result.second}")
            checkThat(UnresolvedQualification.load(root.resolve("infra/iam"), root).size == 7, "EMPTY_AUTHORITY_RESOLVED_ROW")
        }
    },
    Regression("unresolved-state-denies-consumer-claim-release-and-pass") {
        val rows = UnresolvedQualification.load(Canon.module)
        GovernanceAdmission.entries.forEach { operation ->
            expectFailure(operation.rejection, "UNRESOLVED_ADMISSION:${operation.name}") {
                UnresolvedQualification.admit(rows, operation)
            }
        }
    },
    Regression("all-twenty-four-conditions-have-exact-dispositions") {
        val text = Files.readString(Canon.module.resolve("fixtures/materialized/privileged-governance-settlement.jcs.json"))
        val conditions = Regex("\"condition\":\"(IAM-[^\"]+)\"").findAll(text).map { it.groupValues[1] }.toSet()
        val expected = Files.readString(Canon.module.resolve("fixtures/materialized/observation-index.json"))
            .let { source -> Regex("\"(IAM-[^\"]+)\"\\s*:\\s*\\{[^}]*\"disposition\": \"SETTLED_BY_GOVERNANCE\"").findAll(source).map { it.groupValues[1] }.toSet() }
        checkThat(conditions == expected && conditions.size == 24, "SETTLEMENT_EXACT_SET:${conditions.size}:${expected.size}")
        checkThat(text.countSubstring("UNRESOLVED:") == 23, "SETTLEMENT_UNRESOLVED_COUNT")
        checkThat(text.countSubstring("\"external_consumer_disposition\":\"EXECUTED\"") == 1, "SETTLEMENT_EXECUTED_COUNT")
    },
    Regression("inherited-deferrals-have-honest-open-or-load-bearing-settled-dispositions") {
        val text = Files.readString(Canon.module.resolve("fixtures/materialized/deferred-conditions.json"))
        checkThat(Regex("\"condition\":").findAll(text).count() == 490, "DEFERRAL_COUNT")
        checkThat(Regex("\"owner\": \"BGOW-001.45\"").findAll(text).count() == 447, "RELEASE_OPEN_OWNER_COUNT")
        checkThat(Regex("\"owner\": \"BGOW-001.47\"").findAll(text).count() == 9, "REVIEW_OPEN_OWNER_COUNT")
        checkThat(text.countSubstring("\"disposition\": \"SETTLED_BY_UNRESOLVED_REFERENCE\"") == 10, "REFERENCE_SETTLEMENT_COUNT")
        checkThat(text.countSubstring("\"disposition\": \"SETTLED_BY_GOVERNANCE\"") == 24, "GOVERNANCE_SETTLEMENT_COUNT")
        checkThat(!Regex("BGOW-001\\.(08|09|22|44|48|49|56)\"").containsMatchIn(text), "DONE_OR_SETTLED_OWNER_REMAINS")
        checkThat("release candidate verification of" !in text, "MANUFACTURED_ARTEFACT_PREFIX")
    },
    Regression("obligations-map-only-to-executed-regressions") {
        val names = regressions.map { it.name }.toSet()
        val lines = Files.readAllLines(Canon.module.resolve("governance-obligations.tsv"))
        checkThat(lines.first() == "obligation\tregression", "OBLIGATION_HEADERS")
        val mapped = lines.drop(1).filter(String::isNotBlank).map { it.split('\t') }
        checkThat(
            mapped.all { it.size == 2 && (it[1] in names || it[1] == "PYTHON:test_live_keycloak_import_refuses_duplicate_admin_role") },
            "OBLIGATION_REGRESSION_MISSING",
        )
        checkThat(mapped.map { it[0] }.toSet() == setOf(
            "AC1-CTR035", "AC1-PAM-UNRESOLVED", "AC2-APPROVAL", "AC2-BREAK-GLASS",
            "AC3-RFC6962", "AC3-INDEPENDENT-UNRESOLVED", "AC4-REVIEW",
            "AC4-EXTERNAL-UNRESOLVED", "AC5-SETTLEMENT", "AC5-KEYCLOAK", "AC5-OWNERS",
        ), "OBLIGATION_SET")
    },
)

private fun String.countSubstring(value: String): Int = windowed(value.length).count { it == value }

fun main() {
    val filter = System.getenv("BGOW_OPS_IAM_TEST_FILTER").orEmpty()
    val selected = regressions.filter { filter.isBlank() || it.name == filter }
    checkThat(selected.isNotEmpty(), "UNKNOWN_TEST_FILTER:$filter")
    selected.forEach { regression ->
        try {
            regression.body()
            println("PASS ${regression.name}")
        } catch (failure: Throwable) {
            System.err.println("FAIL ${regression.name}: ${failure.message}")
            throw failure
        }
    }
    println("OPS_IAM_REGRESSIONS ${selected.size}/${regressions.size}")
}
