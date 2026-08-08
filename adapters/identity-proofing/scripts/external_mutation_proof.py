"""External-copy mutation proofs for compiled Kotlin and the deferral harness."""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import shutil
import subprocess
import sys

from condition_catalog import ADAPTER_ROOT, ROOT


SCRATCH_ROOT = Path.home() / "bgow-scratch/bgow-013-worker-6"
BUILD_IMAGE = "docker.io/library/gradle@sha256:03305b464e024b29cfaad1c4a41fed61d06d15453176d2180f65bd4358b789a6"
MAIN = "src/main/kotlin/bg/openwallet/adapters/identityproofing/SyntheticIdentityProofingAdapter.kt"
SCHEMA = ROOT / "packages/contracts/identity-proofing-result/v1/contract.schema.json"


@dataclass(frozen=True)
class Mutation:
    name: str
    selector: str
    path: str
    old: bytes
    new: bytes
    kotlin: bool = True
    trials: int = 1


K = Mutation
MUTATIONS = (
    K("result-assurance", "verified-bindings", MAIN, b"assuranceClaim = ASSURANCE,", b'assuranceClaim = "LOA_HIGH",'),
    K("binding-digest", "verified-bindings", MAIN, b"val bindingDigest = sha256Hex(Jcs.encode(callback.bindingDocument()))", b'val bindingDigest = "0".repeat(64)'),
    K("evidence-digest", "verified-bindings", MAIN, b'"evidence_reference" to callback.opaqueEvidenceReference,', b'"evidence_reference" to "SYN-EVIDENCE-MUTATED-01",'),
    K("result-signature", "verified-bindings", MAIN, b"sign(resultSigningKey, Jcs.encode(unsigned.signingDocument()))", b"sign(resultSigningKey, ByteArray(0))"),
    K("terminal-outcome", "terminal-matrix", MAIN, b"callback.assuranceClaim != ASSURANCE || callback.outcome != ProviderOutcome.VERIFIED", b"callback.assuranceClaim != ASSURANCE || false"),
    K("liveness", "evidence-matrix", MAIN, b"!callback.complete || !callback.livenessPassed ||", b"!callback.complete || false ||"),
    K("device", "evidence-matrix", MAIN, b"!callback.livenessPassed || !callback.devicePassed ||", b"!callback.livenessPassed || false ||"),
    K("evidence", "evidence-matrix", MAIN, b"!callback.devicePassed || !callback.evidencePassed", b"!callback.devicePassed || false"),
    K("complete", "evidence-matrix", MAIN, b"if (!callback.complete ||", b"if (false ||"),
    K("bind-route", "binding-matrix", MAIN, b"callback.routeId == request.routeId &&", b"true &&"),
    K("bind-provider", "binding-matrix", MAIN, b"callback.providerId == request.providerId && callback.providerId == providerIdentity.providerId &&", b"true &&"),
    K("bind-provider-version", "binding-matrix", MAIN, b"callback.providerVersion == request.providerVersion &&\n            callback.providerVersion == providerIdentity.providerVersion &&", b"true &&"),
    K("bind-profile", "binding-matrix", MAIN, b"callback.profileId == request.profileId &&", b"true &&"),
    K("bind-purpose", "binding-matrix", MAIN, b"callback.purpose == request.purpose &&", b"true &&"),
    K("bind-audience", "binding-matrix", MAIN, b"callback.audience == request.audience &&", b"true &&"),
    K("bind-state", "binding-matrix", MAIN, b"callback.oauthState == request.oauthState &&", b"true &&"),
    K("bind-nonce", "binding-matrix", MAIN, b"callback.nonce == request.nonce &&", b"true &&"),
    K("bind-issuer-transaction", "binding-matrix", MAIN, b"callback.issuerTransactionId == request.issuerTransactionId &&", b"true &&"),
    K("bind-proofing-transaction", "binding-matrix", MAIN, b"callback.proofingTransactionId == request.proofingTransactionId &&", b"true &&"),
    K("bind-subject", "binding-matrix", MAIN, b"callback.opaqueSubjectReference == request.opaqueSubjectReference &&", b"true &&"),
    K("bind-issued-at", "binding-matrix", MAIN, b"callback.issuedAt == request.issuedAt &&", b"true &&"),
    K("bind-expires-at", "binding-matrix", MAIN, b"callback.expiresAt == request.expiresAt &&", b"true &&"),
    K("bind-source", "binding-matrix", MAIN, b"callback.sourceReference == providerIdentity.sourceReference &&", b"true &&"),
    K("bind-provider-key", "binding-matrix", MAIN, b"callback.signingKeyId == providerIdentity.signingKeyId", b"true"),
    K("bind-assurance", "binding-matrix", MAIN, b"if (callback.assuranceClaim != ASSURANCE ||", b"if (false ||"),
    K("request-route", "request-matrix", MAIN, b"routeId == SyntheticIdentityProofingAdapter.ROUTE &&", b"true &&"),
    K("request-profile", "request-matrix", MAIN, b"profileId == SyntheticIdentityProofingAdapter.PROFILE &&", b"true &&"),
    K("request-purpose", "request-matrix", MAIN, b"purpose == SyntheticIdentityProofingAdapter.PURPOSE &&", b"true &&"),
    K("request-audience", "request-matrix", MAIN, b"audience == SyntheticIdentityProofingAdapter.AUDIENCE &&", b"true &&"),
    K("request-state", "request-matrix", MAIN, b"oauthState.matches(SyntheticIdentityProofingAdapter.OPAQUE_43) &&", b"true &&"),
    K("request-nonce", "request-matrix", MAIN, b"nonce.matches(SyntheticIdentityProofingAdapter.OPAQUE_43) &&", b"true &&"),
    K("request-issuer-transaction", "request-matrix", MAIN, b"issuerTransactionId.matches(SyntheticIdentityProofingAdapter.OPAQUE_22) &&", b"true &&"),
    K("request-proofing-transaction", "request-matrix", MAIN, b"proofingTransactionId.matches(SyntheticIdentityProofingAdapter.OPAQUE_22) &&", b"true &&"),
    K("request-subject", "request-matrix", MAIN, b"proofingTransactionId.matches(SyntheticIdentityProofingAdapter.OPAQUE_22) &&\n        opaqueSubjectReference.matches(SyntheticIdentityProofingAdapter.SYN_REFERENCE) &&", b"proofingTransactionId.matches(SyntheticIdentityProofingAdapter.OPAQUE_22) &&\n        true &&"),
    K("request-future-issued", "request-matrix", MAIN, b"!issuedAt.isAfter(now) &&", b"true &&"),
    K("request-expired", "request-matrix", MAIN, b"issuedAt.isBefore(expiresAt) && now.isBefore(expiresAt) &&", b"true && true &&"),
    K("request-window", "request-matrix", MAIN, b"Duration.between(issuedAt, expiresAt) <= Duration.ofMinutes(15)", b"true"),
    K("request-contract-binding", "request-matrix", MAIN, b"fun isAdmissible(now: Instant): Boolean = binding.isValid() &&", b"fun isAdmissible(now: Instant): Boolean = true &&"),
    K("provider-signature", "signature", MAIN, b"if (!callback.verify(providerVerificationKey))", b"if (false)"),
    K("replay", "replay", MAIN, b"if (!store.begin(request.proofingTransactionId, callback.digest(), request.expiresAt))", b"if (false)"),
    K("synthetic-provenance", "synthetic-provenance", MAIN, b"if (!callback.hasSyntheticReferences())", b"if (false)"),
    K("remediation-authentication", "remediation", MAIN, b"if (!remediationAuthenticator.authenticate(request.actorReference, request.proof))", b"if (false)"),
    K("remediation-eligibility", "remediation", MAIN, b"if (!value.remediationEligible || !now.isBefore(value.expiresAt)) return false", b"if (false || !now.isBefore(value.expiresAt)) return false"),
    K("remediation-rate-limit", "remediation-concurrency", MAIN, b"if (attempts.size >= 3) return false", b"if (false) return false"),
    K(
        "remediation-atomicity",
        "remediation-concurrency",
        MAIN,
        b"""fun recordRemediationAttempt(id: String, actor: String, audit: RemediationAudit): Boolean {
        val value = records[id] ?: return false
        synchronized(value) {""",
        b"""fun recordRemediationAttempt(id: String, actor: String, audit: RemediationAudit): Boolean {
        val value = records[id] ?: return false
        run {""",
        trials=100,
    ),
    K("remediation-no-issuance", "remediation", MAIN, b"fun pending(auditDigest: String) = RemediationDecision(true, false, auditDigest)", b"fun pending(auditDigest: String) = RemediationDecision(true, true, auditDigest)"),
    K("remediation-audit", "remediation", MAIN, b"value.audit += audit", b"value.audit.also { audit.hashCode() }"),
    K("real-provider-gate", "disabled-routes", MAIN, b"fun invokeRealProvider(@Suppress(\"UNUSED_PARAMETER\") request: Any?): AdapterDecision =\n        AdapterDecision.refused(Failure.ROUTE_DISABLED)", b"fun invokeRealProvider(@Suppress(\"UNUSED_PARAMETER\") request: Any?): AdapterDecision =\n        AdapterDecision(true, null, null)"),
    K("eauth-gate", "disabled-routes", MAIN, b"fun invokeEAuthentication(@Suppress(\"UNUSED_PARAMETER\") request: Any?): AdapterDecision =\n        AdapterDecision.refused(Failure.ROUTE_DISABLED)", b"fun invokeEAuthentication(@Suppress(\"UNUSED_PARAMETER\") request: Any?): AdapterDecision =\n        AdapterDecision(true, null, null)"),
    K("loa-high-gate", "disabled-routes", MAIN, b"fun invokeLoaHigh(@Suppress(\"UNUSED_PARAMETER\") request: Any?): AdapterDecision =\n        AdapterDecision.refused(Failure.ROUTE_DISABLED)", b"fun invokeLoaHigh(@Suppress(\"UNUSED_PARAMETER\") request: Any?): AdapterDecision =\n        AdapterDecision(true, null, null)"),
    K("matching-gate", "disabled-routes", MAIN, b"fun invokeMatching(@Suppress(\"UNUSED_PARAMETER\") request: Any?): AdapterDecision =\n        AdapterDecision.refused(Failure.ROUTE_DISABLED)", b"fun invokeMatching(@Suppress(\"UNUSED_PARAMETER\") request: Any?): AdapterDecision =\n        AdapterDecision(true, null, null)"),
    K("construct-provider", "construction", MAIN, b'require(providerIdentity.providerId == "SYN-PROVIDER-LOCAL")', b"require(true)"),
    K("construct-version", "construction", MAIN, b'require(providerIdentity.providerVersion == "1.0.0")', b"require(true)"),
    K("construct-source", "construction", MAIN, b"require(providerIdentity.sourceReference.matches(SYN_REFERENCE))", b"require(true)"),
    K("construct-provider-key", "construction", MAIN, b"require(providerIdentity.signingKeyId.matches(SYN_REFERENCE))", b"require(true)"),
    K("construct-result-key", "construction", MAIN, b"require(resultSigningKeyId.matches(SYN_REFERENCE))", b"require(true)"),
    K("expiry-purge", "bounded-state", MAIN, b"records.entries.removeIf { !now.isBefore(it.value.expiresAt) }", b"records.entries.removeIf { false }"),
    K("transport-surface", "no-surface", MAIN, b"import java.security.KeyPair\n", b"import java.net.Socket\nimport java.security.KeyPair\n"),
    K("compose-network", "compose", "compose.yaml", b'network_mode: "none"', b'network_mode: "bridge"'),
    K("compose-pull", "compose", "compose.yaml", b'pull_policy: "never"', b'pull_policy: "always"'),
    K("compose-real-route", "compose", "compose.yaml", b'BGOW_REAL_PROVIDER_ROUTE: "DISABLED"', b'BGOW_REAL_PROVIDER_ROUTE: "ENABLED"'),
    K("compose-matching-route", "compose", "compose.yaml", b'BGOW_MATCHING_ROUTE: "DISABLED"', b'BGOW_MATCHING_ROUTE: "ENABLED"'),
    K("ctr004-outcome-required", "ctr004-assurance", "contract.schema.json", b'"required": [\n            "assurance_claim",\n            "binding_digest",', b'"required": [\n            "binding_digest",'),
    K("pinned-count", "test_conditions.ConditionLedgerTest.test_exact_pinned_counts_and_all_conditions_are_deferred", "scripts/condition_catalog.py", b'_rows("AC2", ("BGOW-001.17",) * 40),', b'_rows("AC2", ("BGOW-001.17",) * 39),', False),
    K("deferral-owner-nonexistent", "test_conditions.ConditionLedgerTest.test_all_111_deferrals_name_existing_open_nonself_owners", "scripts/condition_catalog.py", b'"BGOW-001.14" if index in {17, 18, 19} else "BGOW-001.17"', b'"BGOW-001.14" if index in {17, 18, 19} else "BGOW-999.999"', False),
    K("deferral-open", "test_conditions.ConditionLedgerTest.test_done_owner_attack", "scripts/condition_harness.py", b'{"To Do", "In Progress"}', b'{"To Do", "In Progress", "Done"}', False),
    K("deferral-nonself", "test_conditions.ConditionLedgerTest.test_self_owner_attack", "scripts/condition_harness.py", b"nonself = owner != TASK_ID", b"nonself = True", False),
    K("deferral-disable", "test_conditions.ConditionLedgerTest.test_each_deferral_has_disable_restore_proof_for_all_three_owner_attacks", "scripts/condition_harness.py", b"with disabled(index):", b"with disabled(-1):", False),
)


def _remove_case(path: Path) -> None:
    if path.parent != SCRATCH_ROOT or not path.name.startswith(("control", "case-")):
        raise RuntimeError(f"refusing cleanup outside assigned scratch children: {path}")
    if not path.exists():
        return
    for child in sorted(path.rglob("*"), key=lambda item: len(item.parts), reverse=True):
        if child.is_symlink() or child.is_file():
            child.unlink()
        elif child.is_dir():
            child.rmdir()
    path.rmdir()


def _copy_case(path: Path) -> None:
    shutil.copytree(ADAPTER_ROOT, path)
    shutil.copy2(SCHEMA, path / "contract.schema.json")


def _kotlin_run(
    case_root: Path,
    selectors: tuple[str, ...],
    trials: int = 1,
) -> subprocess.CompletedProcess[str]:
    command = """
set -eu
mkdir -p /work/main /work/test
java --enable-native-access=ALL-UNNAMED -Djansi.tmpdir=/work -cp '/opt/gradle/lib/*' \
  org.jetbrains.kotlin.cli.jvm.K2JVMCompiler -Werror -no-stdlib -no-reflect \
  -classpath /opt/gradle/lib/kotlin-stdlib-2.3.20.jar -d /work/main -jvm-target 25 \
  /case/src/main/kotlin/bg/openwallet/adapters/identityproofing/SyntheticIdentityProofingAdapter.kt
java --enable-native-access=ALL-UNNAMED -Djansi.tmpdir=/work -cp '/opt/gradle/lib/*' \
  org.jetbrains.kotlin.cli.jvm.K2JVMCompiler -Werror -no-stdlib -no-reflect \
  -classpath /work/main:/opt/gradle/lib/kotlin-stdlib-2.3.20.jar -d /work/test \
  -Xfriend-paths=/work/main -jvm-target 25 \
  /case/src/test/kotlin/bg/openwallet/adapters/identityproofing/SyntheticIdentityProofingAdapterTest.kt
printf 'COMPILED\n'
cd /case
if [ "$#" -gt 0 ]; then
  if [ "$BGOW_MUTATION_TRIALS" -eq 1 ]; then
    java -cp /work/test:/work/main:/opt/gradle/lib/kotlin-stdlib-2.3.20.jar \
      bg.openwallet.adapters.identityproofing.SyntheticIdentityProofingAdapterTestKt "$@"
  else
    killed=0
    iteration=1
    set +e
    while [ "$iteration" -le "$BGOW_MUTATION_TRIALS" ]; do
      java -cp /work/test:/work/main:/opt/gradle/lib/kotlin-stdlib-2.3.20.jar \
        bg.openwallet.adapters.identityproofing.SyntheticIdentityProofingAdapterTestKt "$@" \
        >/work/trial-output 2>&1
      status=$?
      if [ "$status" -ne 0 ]; then
        killed=$((killed + 1))
      fi
      iteration=$((iteration + 1))
    done
    set -e
    printf 'MEASURED_KILL_RATE %s/%s\n' "$killed" "$BGOW_MUTATION_TRIALS"
    if [ "$killed" -gt 0 ]; then
      exit 1
    fi
  fi
fi
"""
    return subprocess.run(
        [
            "docker", "run", "--rm", "--platform", "linux/amd64", "--network", "none", "--read-only",
            "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=268435456",
            "--tmpfs", "/work:rw,exec,nosuid,nodev,size=536870912",
            "--mount", f"type=bind,src={case_root},dst=/case,readonly",
            "--mount", f"type=bind,src={ROOT},dst=/workspace,readonly",
            "--mount", f"type=bind,src={case_root / 'contract.schema.json'},dst=/workspace/packages/contracts/identity-proofing-result/v1/contract.schema.json,readonly",
            "--env", "BGOW_REPOSITORY_ROOT=/workspace",
            "--env", f"BGOW_MUTATION_TRIALS={trials}",
            "--entrypoint", "/bin/sh", BUILD_IMAGE, "-c", command, "mutation-proof", *selectors,
        ],
        text=True,
        capture_output=True,
    )


def _python_run(case_root: Path, selector: str) -> tuple[subprocess.CompletedProcess[str], subprocess.CompletedProcess[str] | None]:
    compilation = _kotlin_run(case_root, ())
    if compilation.returncode != 0 or "COMPILED" not in compilation.stdout:
        return compilation, None
    environment = os.environ.copy()
    environment["PYTHONPATH"] = str(case_root / "scripts")
    environment["BGOW_REPOSITORY_ROOT"] = str(ROOT)
    result = subprocess.run(
        [sys.executable, "-B", "-m", "unittest", "-v", selector],
        cwd=case_root / "scripts",
        env=environment,
        text=True,
        capture_output=True,
    )
    return compilation, result


def _named_python_test_failed(selector: str, result: subprocess.CompletedProcess[str]) -> bool:
    name = selector.rsplit(".", 1)[-1]
    output = result.stdout + result.stderr
    return result.returncode != 0 and (f"FAIL: {name} (" in output or f"ERROR: {name} (" in output)


def main() -> int:
    if not SCRATCH_ROOT.is_dir() or any(SCRATCH_ROOT.iterdir()):
        raise SystemExit(f"assigned scratch must exist and be empty: {SCRATCH_ROOT}")
    failures: list[str] = []
    selected_names = {name for name in os.environ.get("BGOW_MUTATION_NAMES", "").split(",") if name}
    mutations = tuple(item for item in MUTATIONS if not selected_names or item.name in selected_names)
    if selected_names and selected_names != {item.name for item in mutations}:
        raise SystemExit(f"unknown mutation selection: {sorted(selected_names - {item.name for item in mutations})}")
    control = SCRATCH_ROOT / "control"
    try:
        _copy_case(control)
        kotlin_selectors = tuple(dict.fromkeys(item.selector for item in mutations if item.kotlin))
        python_selectors = tuple(dict.fromkeys(item.selector for item in mutations if not item.kotlin))
        kotlin_control = _kotlin_run(control, kotlin_selectors)
        if kotlin_control.returncode != 0:
            failures.append(f"Kotlin control failed: {(kotlin_control.stdout + kotlin_control.stderr)[-2000:]}")
        for selector in python_selectors:
            compilation, result = _python_run(control, selector)
            if compilation.returncode != 0 or result is None or result.returncode != 0:
                output = compilation.stdout + compilation.stderr
                if result is not None:
                    output += result.stdout + result.stderr
                failures.append(f"Python control failed for {selector}: {output[-1200:]}")
        for index, mutation in (() if failures else enumerate(mutations, 1)):
            case = SCRATCH_ROOT / f"case-{index:02d}-{mutation.name}"
            try:
                _copy_case(case)
                target = case / mutation.path
                payload = target.read_bytes()
                count = payload.count(mutation.old)
                if count != 1:
                    failures.append(f"{mutation.name}: mutation site count={count}")
                    continue
                target.write_bytes(payload.replace(mutation.old, mutation.new, 1))
                if mutation.kotlin:
                    result = _kotlin_run(case, (mutation.selector,), mutation.trials)
                    output = result.stdout + result.stderr
                    built = "COMPILED" in output
                    named_failed = result.returncode != 0 and f"RUNNING {mutation.selector}" in output
                    if mutation.trials > 1:
                        named_failed = f"MEASURED_KILL_RATE {mutation.trials}/{mutation.trials}" in output
                else:
                    compilation, python_result = _python_run(case, mutation.selector)
                    output = compilation.stdout + compilation.stderr
                    if python_result is not None:
                        output += python_result.stdout + python_result.stderr
                    built = compilation.returncode == 0 and "COMPILED" in compilation.stdout
                    named_failed = python_result is not None and _named_python_test_failed(mutation.selector, python_result)
                if not built:
                    failures.append(f"{mutation.name}: mutated Kotlin did not compile: {output[-1000:]}")
                elif not named_failed:
                    failures.append(f"{mutation.name}: named test did not fail: {output[-1000:]}")
                elif mutation.new not in target.read_bytes():
                    failures.append(f"{mutation.name}: intended mutation is absent")
                else:
                    print(f"PROVED {index:02d}/{len(mutations)} {mutation.name} :: {mutation.selector}")
                    if mutation.trials > 1:
                        print(f"MEASURED {mutation.name} bare lock removal: {mutation.trials}/{mutation.trials} killed")
            finally:
                _remove_case(case)
    finally:
        _remove_case(control)
    leftovers = tuple(SCRATCH_ROOT.iterdir())
    if leftovers:
        failures.append(f"scratch has leftover children: {[path.name for path in leftovers]}")
    if failures:
        print("\n".join(f"FAILED {failure}" for failure in failures), file=sys.stderr)
        return 1
    print(f"PROVED {len(mutations)} regressions")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
