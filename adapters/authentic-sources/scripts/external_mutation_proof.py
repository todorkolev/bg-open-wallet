"""External-copy mutation proof for the Kotlin adapter and condition harness."""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import shutil
import subprocess
import sys

from condition_catalog import ADAPTER_ROOT, ROOT


SCRATCH_ROOT = Path.home() / "bgow-scratch/bgow-012-worker-8"
BUILD_IMAGE = "docker.io/library/gradle@sha256:03305b464e024b29cfaad1c4a41fed61d06d15453176d2180f65bd4358b789a6"
MAIN = "src/main/kotlin/bg/openwallet/adapters/authenticsources/SyntheticAuthenticSourceAdapter.kt"


@dataclass(frozen=True)
class Mutation:
    name: str
    selector: str
    path: str
    old: bytes
    new: bytes
    kotlin: bool = True


K = Mutation
MUTATIONS = (
    K("registry-bytes", "registry-bytes", "registry/synthetic-registry-v1.jcs", b',"schema_version":"SYN-PID-SNAPSHOT-V1"}', b',"schema_version":"SYN-PID-SNAPSHOT-V1"} '),
    K("jcs-separator", "registry-bytes", MAIN, b'.joinToString(separator = ",", prefix = "{", postfix = "}")', b'.joinToString(separator = ", ", prefix = "{", postfix = "}")'),
    K("exact-decision", "exact-decision", MAIN, b'EXACT_MATCH("EXACT_MATCH", "")', b'EXACT_MATCH("NO_MATCH", "")'),
    K("not-found-decision", "not-found-decision", MAIN, b'NO_MATCH("NO_MATCH", "")', b'NO_MATCH("EXACT_MATCH", "")'),
    K("partial-guard", "partial-guard", MAIN, b'!candidates.single().hasAllMandatoryClaims() -> SourceOutcome.PARTIAL_MATCH', b'false && !candidates.single().hasAllMandatoryClaims() -> SourceOutcome.PARTIAL_MATCH'),
    K(
        "ambiguity-guard", "ambiguity-guard", MAIN,
        b'candidates.size > 1 -> SourceOutcome.AMBIGUOUS',
        b'false && candidates.size > 1 -> SourceOutcome.AMBIGUOUS',
    ),
    K("request-freshness", "freshness-guard", MAIN, b'if (!now.isBefore(request.payload.freshUntil)) {', b'if (false && !now.isBefore(request.payload.freshUntil)) {'),
    K("record-freshness", "freshness-guard", MAIN, b'now.isBefore(candidates.single().validFrom) || !now.isBefore(candidates.single().validUntil) ->', b'false && (now.isBefore(candidates.single().validFrom) || !now.isBefore(candidates.single().validUntil)) ->'),
    K("authority-guard", "authority-guard", MAIN, b'candidates.single().authority != SyntheticRegistry.AUTHORITY -> SourceOutcome.WRONG_AUTHORITY', b'false && candidates.single().authority != SyntheticRegistry.AUTHORITY -> SourceOutcome.WRONG_AUTHORITY'),
    K("schema-guard", "schema-binding-guards", MAIN, b'if (payload.sourceSchemaVersion != SyntheticRegistry.SCHEMA_VERSION) return "SOURCE_SCHEMA_MISMATCH"', b'if (false && payload.sourceSchemaVersion != SyntheticRegistry.SCHEMA_VERSION) return "SOURCE_SCHEMA_MISMATCH"'),
    K("profile-guard", "schema-binding-guards", MAIN, b'if (payload.sourceProfileId != SyntheticRegistry.PROFILE) return "SOURCE_PROFILE_UNKNOWN"', b'if (false && payload.sourceProfileId != SyntheticRegistry.PROFILE) return "SOURCE_PROFILE_UNKNOWN"'),
    K("purpose-guard", "schema-binding-guards", MAIN, b'if (payload.purpose != "PID_ISSUANCE") return "SOURCE_PURPOSE_MISMATCH"', b'if (false && payload.purpose != "PID_ISSUANCE") return "SOURCE_PURPOSE_MISMATCH"'),
    K("snapshot-binding", "schema-binding-guards", MAIN, b'if (snapshot != null && snapshotDigest != request.payload.sourceSnapshotDigest) {', b'if (false && snapshot != null && snapshotDigest != request.payload.sourceSnapshotDigest) {'),
    K("transaction-binding", "result-binding-guards", MAIN, b'if (result.payload.transactionId != request.payload.transactionId) {', b'if (false && result.payload.transactionId != request.payload.transactionId) {'),
    K("issuance-binding", "result-binding-guards", MAIN, b'if (result.payload.issuanceBindingDigest != expected) {', b'if (false && result.payload.issuanceBindingDigest != expected) {'),
    K("envelope-binding", "result-binding-guards", MAIN, b'if (result.binding != request.binding) {', b'if (false && result.binding != request.binding) {'),
    K("partial-result", "result-binding-guards", MAIN, b'if (result.payload.decision == "PARTIAL_MATCH") {', b'if (false && result.payload.decision == "PARTIAL_MATCH") {'),
    K("ambiguous-result", "result-binding-guards", MAIN, b'if (result.payload.decision == "AMBIGUOUS") {', b'if (false && result.payload.decision == "AMBIGUOUS") {'),
    K("production-claim", "closed-envelope", MAIN, b'if (productionClaim) return "SOURCE_PRODUCTION_CLAIM_FORBIDDEN"', b'if (false && productionClaim) return "SOURCE_PRODUCTION_CLAIM_FORBIDDEN"'),
    K("privacy-context", "closed-envelope", MAIN, b'if (privacyContext != PrivacyContext()) return "SOURCE_PRIVACY_CONTEXT_MISMATCH"', b'if (false && privacyContext != PrivacyContext()) return "SOURCE_PRIVACY_CONTEXT_MISMATCH"'),
    K("contract-binding", "closed-envelope", MAIN, b'if (!binding.isValid()) return "SOURCE_CONTRACT_BINDING_MISMATCH"', b'if (false && !binding.isValid()) return "SOURCE_CONTRACT_BINDING_MISMATCH"'),
    K("ts11-gate", "ts11-gate", MAIN, b'AdapterDecision.refused("CATALOGUE_ROUTE_DISABLED")', b'AdapterDecision.refused("CATALOGUE_ROUTE_ENABLED")'),
    K("persistence-bound", "persistence-bound", MAIN, b'expiresAt = minOf(request.freshUntil, now.plus(Duration.ofMinutes(15)))', b'expiresAt = minOf(request.freshUntil, now.plus(Duration.ofMinutes(16)))'),
    K("explicit-delete", "persistence-bound", MAIN, b'fun delete(key: String): Boolean = values.remove(key) != null', b'fun delete(key: String): Boolean = false'),
    K("expiry-purge", "expiry-purge", MAIN, b'values.entries.removeIf { !now.isBefore(it.value.expiresAt) }', b'values.entries.removeIf { false }'),
    K("private-registry-input", "synthetic-only", MAIN, b'class SyntheticAuthenticSourceAdapter private constructor(', b'class SyntheticAuthenticSourceAdapter('),
    K("source-namespace", "synthetic-only", MAIN, b'if (!sourceId.startsWith("SYN-")) {', b'if (false && !sourceId.startsWith("SYN-")) {'),
    K("compose-network", "compose-surface", "compose.yaml", b'network_mode: "none"', b'network_mode: "bridge"'),
    K("transport-surface", "no-transport-surface", MAIN, b'import java.security.MessageDigest', b'import java.net.Socket\nimport java.security.MessageDigest'),
    K("closed-schema-output", "exact-decision", MAIN, b'"contract_id" to contractId,', b'"contract_identifier" to contractId,'),
    K("pinned-count", "test_conditions.ConditionLedgerTest.test_exact_pinned_counts_and_two_valued_classification", "scripts/condition_catalog.py", b'return {"schema_version": 1, "pinned_counts": DECLARED_COUNTS, "conditions": conditions}', b'return {"schema_version": 1, "pinned_counts": {**DECLARED_COUNTS, "T": 24}, "conditions": conditions}', False),
    K("generated-catalogue", "test_conditions.ConditionLedgerTest.test_generated_catalogue_is_byte_identical", "condition-catalog.json", b'  "schema_version": 1\n}\n', b'  "schema_version": 2\n}\n', False),
    K("condition-predicate", "test_conditions.ConditionLedgerTest.test_every_condition_has_exact_anchor_predicate_and_isolated_case", "scripts/condition_catalog.py", b'                "predicate": predicate,\n', b'', False),
    K("observed-authority-set", "test_conditions.ConditionLedgerTest.test_observed_sources_use_only_plan_admissible_path_authorities", "scripts/condition_catalog.py", b'"RFC 8785 JCS canonicalisation"', b'"project-invented-json"', False),
    K("deferral-owner-nonexistent", "test_conditions.ConditionLedgerTest.test_all_deferrals_name_existing_nonself_owners", "scripts/condition_catalog.py", b'("accept only generated records", 58, "BGOW-001.17",', b'("accept only generated records", 58, "BGOW-999.999",', False),
    K("deferral-owner-self", "test_conditions.ConditionLedgerTest.test_all_deferrals_name_existing_nonself_owners", "scripts/condition_catalog.py", b'("accept only generated records", 58, "BGOW-001.17",', b'("accept only generated records", 58, "BGOW-001.12",', False),
    K("deferral-exists", "test_conditions.ConditionLedgerTest.test_nonexistent_deferral_owner_fails_exactly_one_row", "scripts/condition_harness.py", b"exists = isinstance(owner, str) and bool(owner) and task_exists(owner)", b"exists = True", False),
    K("deferral-nonself", "test_conditions.ConditionLedgerTest.test_self_deferral_owner_fails_exactly_one_row", "scripts/condition_harness.py", b'nonself = owner != "BGOW-001.12"', b"nonself = True", False),
    K("deferral-disable", "test_conditions.ConditionLedgerTest.test_each_deferred_condition_has_disable_restore_proof", "scripts/condition_harness.py", b"with disabled(identifier):\n                mutation_caught = identifier in deferral_errors(failing)", b'with disabled("not-the-target"):\n                mutation_caught = identifier in deferral_errors(failing)', False),
    K("observed-s01", "test_conditions.ConditionLedgerTest.test_each_observed_condition_has_disable_restore_proof", "scripts/condition_harness.py", b'if request_payload.get("source_profile_id") != "synthetic-registry-v1":', b'if False and request_payload.get("source_profile_id") != "synthetic-registry-v1":', False),
    K("observed-rfc8785", "test_conditions.ConditionLedgerTest.test_each_observed_condition_has_disable_restore_proof", "scripts/condition_harness.py", b'elif identifier == "S-03-RFC8785":\n            parsed = json.loads(snapshot.decode("utf-8"))\n            if snapshot != jcs(parsed):', b'elif identifier == "S-03-RFC8785":\n            parsed = json.loads(snapshot.decode("utf-8"))\n            if False and snapshot != jcs(parsed):', False),
    K("observed-utf8", "test_conditions.ConditionLedgerTest.test_each_observed_condition_has_disable_restore_proof", "scripts/condition_harness.py", b'elif identifier == "S-03-UTF8":\n            snapshot.decode("utf-8", errors="strict")', b'elif identifier == "S-03-UTF8":\n            snapshot.decode("utf-8", errors="replace")', False),
    K("observed-sha256", "test_conditions.ConditionLedgerTest.test_each_observed_condition_has_disable_restore_proof", "scripts/condition_harness.py", b'if request_payload.get("source_snapshot_digest", "").lower() != hashlib.sha256(snapshot).hexdigest():', b'if False and request_payload.get("source_snapshot_digest", "").lower() != hashlib.sha256(snapshot).hexdigest():', False),
    K("observed-canonical-input", "test_conditions.ConditionLedgerTest.test_each_observed_condition_has_disable_restore_proof", "scripts/condition_harness.py", b'elif identifier == "S-28-CANONICAL-JSON":\n            if _payload_property("lookup_pid_source", "source_snapshot_digest") is None:\n                return Decision(False)\n            parsed = json.loads(snapshot.decode("utf-8"))\n            if snapshot != jcs(parsed):', b'elif identifier == "S-28-CANONICAL-JSON":\n            if _payload_property("lookup_pid_source", "source_snapshot_digest") is None:\n                return Decision(False)\n            parsed = json.loads(snapshot.decode("utf-8"))\n            if False and snapshot != jcs(parsed):', False),
    K("observed-lowercase", "test_conditions.ConditionLedgerTest.test_each_observed_condition_has_disable_restore_proof", "scripts/condition_harness.py", b'if re.fullmatch(r"[0-9a-f]{64}", request_payload.get("source_snapshot_digest", "")) is None:', b'if False and re.fullmatch(r"[0-9a-f]{64}", request_payload.get("source_snapshot_digest", "")) is None:', False),
    K("observed-purpose", "test_conditions.ConditionLedgerTest.test_each_observed_condition_has_disable_restore_proof", "scripts/condition_harness.py", b'if "purpose" not in request_payload:', b'if False and "purpose" not in request_payload:', False),
    K("observed-authorization", "test_conditions.ConditionLedgerTest.test_each_observed_condition_has_disable_restore_proof", "scripts/condition_harness.py", b'if "authorization_digest" not in request_payload:', b'if False and "authorization_digest" not in request_payload:', False),
    K("observed-transaction", "test_conditions.ConditionLedgerTest.test_each_observed_condition_has_disable_restore_proof", "scripts/condition_harness.py", b'if "transaction_id" not in request_payload or "transaction_id" not in result_payload:', b'if False and ("transaction_id" not in request_payload or "transaction_id" not in result_payload):', False),
    K("observed-disable-proof", "test_conditions.ConditionLedgerTest.test_each_observed_condition_has_disable_restore_proof", "scripts/condition_harness.py", b'with disabled(case.identifier):', b'with disabled("NON_EXISTENT"):', False),
    K("deferred-disable-proof", "test_conditions.ConditionLedgerTest.test_each_deferred_condition_has_disable_restore_proof", "scripts/condition_harness.py", b'with disabled(identifier):', b'with disabled("NON_EXISTENT"):', False),
    K("neutralised-predicate-escape", "test_conditions.ConditionLedgerTest.test_neutralised_one_predicate_is_reported_unproven", "scripts/condition_harness.py", b'outcomes.append(ProofOutcome(case.identifier, "UNPROVEN_CASE_ADMITTED"))', b'outcomes.append(ProofOutcome(case.identifier, "PROVED"))', False),
    K("refusal-text-escape", "test_conditions.ConditionLedgerTest.test_refusal_text_cannot_replace_actual_refusal", "scripts/condition_harness.py", b'outcomes.append(ProofOutcome(case.identifier, "UNPROVEN_CASE_ADMITTED"))', b'outcomes.append(ProofOutcome(case.identifier, "PROVED"))', False),
)


def _copy_module(case_root: Path) -> None:
    shutil.copytree(ADAPTER_ROOT, case_root)


def _kotlin_run(case_root: Path, selectors: tuple[str, ...]) -> subprocess.CompletedProcess[str]:
    command = """
set -eu
mkdir -p /work/main /work/test
java --enable-native-access=ALL-UNNAMED -Djansi.tmpdir=/work -cp '/opt/gradle/lib/*' \
  org.jetbrains.kotlin.cli.jvm.K2JVMCompiler -Werror -no-stdlib -no-reflect \
  -classpath /opt/gradle/lib/kotlin-stdlib-2.3.20.jar -d /work/main -jvm-target 25 \
  /case/src/main/kotlin/bg/openwallet/adapters/authenticsources/SyntheticAuthenticSourceAdapter.kt
java --enable-native-access=ALL-UNNAMED -Djansi.tmpdir=/work -cp '/opt/gradle/lib/*' \
  org.jetbrains.kotlin.cli.jvm.K2JVMCompiler -Werror -no-stdlib -no-reflect \
  -classpath /work/main:/opt/gradle/lib/kotlin-stdlib-2.3.20.jar -d /work/test \
  -Xfriend-paths=/work/main -jvm-target 25 \
  /case/src/test/kotlin/bg/openwallet/adapters/authenticsources/SyntheticAuthenticSourceAdapterTest.kt
printf 'COMPILED\n'
cd /case
if [ "$#" -gt 0 ]; then
  java -cp /work/test:/work/main:/opt/gradle/lib/kotlin-stdlib-2.3.20.jar \
    bg.openwallet.adapters.authenticsources.SyntheticAuthenticSourceAdapterTestKt "$@"
fi
"""
    return subprocess.run(
        [
            "docker", "run", "--rm", "--platform", "linux/amd64", "--network", "none", "--read-only",
            "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=268435456",
            "--tmpfs", "/work:rw,exec,nosuid,nodev,size=536870912",
            "--mount", f"type=bind,src={case_root},dst=/case,readonly",
            "--mount", f"type=bind,src={ROOT},dst=/workspace,readonly",
            "--env", "BGOW_REPOSITORY_ROOT=/workspace",
            "--entrypoint", "/bin/sh", BUILD_IMAGE, "-c", command, "mutation-proof", *selectors,
        ],
        text=True,
        capture_output=True,
    )


def _python_run(
    case_root: Path, selectors: tuple[str, ...],
) -> tuple[subprocess.CompletedProcess[str], subprocess.CompletedProcess[str] | None]:
    observation = _kotlin_run(case_root, ("condition-observation",))
    if observation.returncode != 0 or "COMPILED" not in observation.stdout:
        return observation, None
    environment = os.environ.copy()
    environment["PYTHONPATH"] = str(case_root / "scripts")
    environment["BGOW_REPOSITORY_ROOT"] = str(ROOT)
    environment["BGOW_CONDITION_OBSERVATION_TEXT"] = observation.stdout
    proved = subprocess.run(
        [sys.executable, "-B", "-m", "unittest", "-v", *selectors],
        cwd=case_root / "scripts",
        env=environment,
        text=True,
        capture_output=True,
    )
    return observation, proved


def _python_named_test_failed(selector: str, result: subprocess.CompletedProcess[str]) -> bool:
    output = result.stdout + result.stderr
    test_name = selector.rsplit(".", 1)[-1]
    return result.returncode != 0 and f"FAIL: {test_name} (" in output


def main() -> int:
    if not SCRATCH_ROOT.is_dir():
        raise SystemExit(f"scratch root missing: {SCRATCH_ROOT}")
    if any(SCRATCH_ROOT.iterdir()):
        raise SystemExit(f"scratch root must be empty: {SCRATCH_ROOT}")

    failures: list[str] = []
    control_root = SCRATCH_ROOT / "control"
    try:
        _copy_module(control_root)
        kotlin_selectors = tuple(dict.fromkeys(row.selector for row in MUTATIONS if row.kotlin))
        python_selectors = tuple(dict.fromkeys(row.selector for row in MUTATIONS if not row.kotlin))
        kotlin_control = _kotlin_run(control_root, kotlin_selectors)
        python_control_build, python_control = _python_run(control_root, python_selectors)
        if kotlin_control.returncode != 0:
            failures.append(f"Kotlin control failed: {(kotlin_control.stdout + kotlin_control.stderr)[-2000:]}")
        if python_control is None or python_control_build.returncode != 0 or python_control.returncode != 0:
            output = python_control_build.stdout + python_control_build.stderr
            if python_control is not None:
                output += python_control.stdout + python_control.stderr
            failures.append(f"Python control failed: {output[-2000:]}")
        for index, mutation in (() if failures else enumerate(MUTATIONS, 1)):
            case_root = SCRATCH_ROOT / f"case-{index:02d}-{mutation.name}"
            try:
                _copy_module(case_root)
                target = case_root / mutation.path
                payload = target.read_bytes()
                count = payload.count(mutation.old)
                if count != 1:
                    failures.append(f"{mutation.name}: mutation site count={count}")
                    continue
                target.write_bytes(payload.replace(mutation.old, mutation.new, 1))
                if mutation.kotlin:
                    result = _kotlin_run(case_root, (mutation.selector,))
                    output = result.stdout + result.stderr
                    built = "COMPILED" in output
                    named_test_failed = (
                        result.returncode != 0
                        and f"RUNNING {mutation.selector}" in output
                    )
                else:
                    build_result, test_result = _python_run(case_root, (mutation.selector,))
                    output = build_result.stdout + build_result.stderr
                    if test_result is not None:
                        output += test_result.stdout + test_result.stderr
                    built = build_result.returncode == 0 and "COMPILED" in build_result.stdout
                    named_test_failed = test_result is not None and _python_named_test_failed(mutation.selector, test_result)
                if not built:
                    failures.append(f"{mutation.name}: mutated code did not build: {output[-1000:]}")
                elif not named_test_failed:
                    failures.append(f"{mutation.name}: named test did not fail: {output[-1000:]}")
                elif mutation.new not in target.read_bytes():
                    failures.append(f"{mutation.name}: intended site was not changed")
                else:
                    print(f"PROVED {index:02d}/{len(MUTATIONS)} {mutation.name} :: {mutation.selector}")
            finally:
                if case_root.exists():
                    shutil.rmtree(case_root)
    finally:
        if control_root.exists():
            shutil.rmtree(control_root)
    return _finish(failures)


def _finish(failures: list[str]) -> int:
    leftovers = tuple(SCRATCH_ROOT.iterdir())
    if leftovers:
        failures.append(f"scratch root has leftovers: {[path.name for path in leftovers]}")
    if failures:
        print("\n".join(f"FAILED {item}" for item in failures), file=sys.stderr)
        return 1
    print(f"PROVED {len(MUTATIONS)} regressions")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
