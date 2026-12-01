#!/usr/bin/env python3

from __future__ import annotations

import argparse
import collections
import base64
import copy
import contextlib
import importlib.util
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]
ASSESSMENT_DIR = ROOT / "scripts/build/mobile-static-assessment"
SPEC = importlib.util.spec_from_file_location("mobsf_offline_assess", ASSESSMENT_DIR / "mobsf-offline-assess.py")
assert SPEC and SPEC.loader
wrapper = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(wrapper)


def load_jcs(filename: str) -> dict[str, object]:
    raw = (ASSESSMENT_DIR / filename).read_bytes()
    value = json.loads(raw)
    if raw != wrapper.canonical_bytes(value):
        raise AssertionError(f"not canonical JCS: {filename}")
    return value


def encoded(value: object) -> str:
    return base64.urlsafe_b64encode(wrapper.canonical_bytes(value)).rstrip(b"=").decode("ascii")


def trusted_time_proof(request: dict[str, object], **changes: object) -> bytes:
    header: dict[str, object] = {
        "alg": "ES256",
        "kid": "trusted-time-signer." + base64.urlsafe_b64encode(b"k" * 32).rstrip(b"=").decode("ascii"),
        "typ": "application/vnd.bg-open-wallet.trusted-time-refresh-proof.v1+jws",
    }
    payload: dict[str, object] = {
        "profile_id": wrapper.PROFILE_ID,
        "run_id": request["run_id"],
        "client_challenge": base64.urlsafe_b64encode(b"c" * 32).rstrip(b"=").decode("ascii"),
        "anchor_sequence": 7,
        "anchor_digest": "a" * 64,
        "server_time": request["assessed_at"],
        "expires_at": "2026-01-01T00:01:00Z",
    }
    header.update(changes.pop("header", {}))
    payload.update(changes.pop("payload", {}))
    signature = changes.pop("signature", (1).to_bytes(32, "big") + (1).to_bytes(32, "big"))
    if changes:
        raise AssertionError(f"unknown proof changes: {changes}")
    signature_encoded = base64.urlsafe_b64encode(signature).rstrip(b"=").decode("ascii")
    return f"{encoded(header)}.{encoded(payload)}.{signature_encoded}".encode("ascii")


def schema_example(schema: dict[str, object], counter: list[int]) -> object:
    if "const" in schema:
        return schema["const"]
    if "enum" in schema:
        return schema["enum"][0]
    kind = schema.get("type")
    if kind == "object":
        return {key: schema_example(schema["properties"][key], counter) for key in schema.get("required", [])}
    if kind == "array":
        return [schema_example(schema["items"], counter) for _ in range(schema.get("minItems", 0))]
    if kind == "integer":
        return schema.get("minimum", 0)
    if kind == "boolean":
        return False
    if kind != "string":
        raise AssertionError(f"unsupported fixture schema type: {kind}")
    counter[0] += 1
    number = counter[0]
    pattern = schema.get("pattern")
    examples = {
        "^[0-9a-f]{64}$": f"{number:064x}",
        "^[A-Za-z0-9_-]{22}$": ("A" * 21) + str(number % 10),
        "^[0-9]+(?:\\.[0-9]+)*$": f"1.{number}",
        "^(?!/)(?!.*(?:^|/)\\.\\.(?:/|$))(?!.*\\\\)[A-Za-z0-9._/-]+$": f"path{number}",
        "^[A-Za-z0-9._:-]{1,256}$": f"id-{number}",
        "^[^\\x00-\\x1f]{1,256}$": f"value-{number}",
        "^[a-z][a-z0-9-]{0,127}$": f"value-{number}",
        "^(?:ABSENT|[0-9a-f]+)$": f"{number:x}",
        "^Payload/[A-Za-z0-9._/-]+$": f"Payload/App{number}",
        "^[!-~]{1,64}$": f"value-{number}",
        "^[0-9A-F]{8}-[0-9A-F]{4}-[1-5][0-9A-F]{3}-[89AB][0-9A-F]{3}-[0-9A-F]{12}$": f"00000000-0000-4000-8000-{number:012X}",
        "^[0-9]+(?:\\.[0-9]+)+$": f"1.2.{number}",
        "^[0-9]+(?:\\.[0-9]+)+:(?:ABSENT|[0-9a-f]+)$": f"1.2.{number}:ABSENT",
        "^[0-9]{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12][0-9]|3[01])T(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]Z$": "2026-01-01T00:00:00Z",
        "^[A-Z0-9]{10}$": "ABCDEFGHI0",
        "^[A-Za-z0-9.-]{1,255}$": f"value.{number}",
        "^bg\\.openwallet\\.synthetic\\.r[0-9a-f]+\\.wallet$": f"bg.openwallet.synthetic.r{number:x}.wallet",
    }
    if pattern not in examples:
        raise AssertionError(f"no fixture for schema pattern: {pattern}")
    return examples[pattern]


class MobileStaticAssessmentTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.policy = load_jcs("mobsf-policy-v1.jcs.json")
        cls.config = load_jcs("mobsf-config-v1.jcs.json")
        cls.command = load_jcs("mobsf-command-v1.jcs.json")
        cls.rules = load_jcs("mobsf-rule-data-v1.jcs.json")
        cls.toolchains = json.loads((ROOT / "scripts/build/toolchains.lock.json").read_bytes())
        cls.request_schema = json.loads((ROOT / "packages/contracts/generated/evidence/mobile-static-assessment-request-v1.schema.json").read_bytes())
        cls.result_schema = json.loads((ROOT / "packages/contracts/generated/evidence/mobile-static-assessment-result-v1.schema.json").read_bytes())

    def request(self) -> dict[str, object]:
        return {
            "schema_version": 1, "profile_id": wrapper.PROFILE_ID, "execution_overlay": wrapper.OVERLAY,
            "run_id": "A" * 22, "platform": "ANDROID", "artifact_id": "android-wallet-apk",
            "artifact_filename": "android-wallet-apk.apk", "artifact_sha256": "0" * 64,
            "qualification_lock_sha256": "1" * 64, "toolchains_lock_sha256": "2" * 64,
            "assessed_at": "2026-01-01T00:00:00Z", "trusted_time_proof_jws_sha256": "3" * 64,
        }

    def empty_result(self) -> tuple[dict[str, object], dict[str, object], bytes, bytes]:
        request = self.request()
        request_raw = wrapper.canonical_bytes(request)
        redaction_raw = b"redaction-evidence"
        result = {
            "schema_version": 1, "profile_id": wrapper.PROFILE_ID, "execution_overlay": wrapper.OVERLAY,
            "run_id": request["run_id"], "platform": request["platform"], "artifact_id": request["artifact_id"],
            "artifact_sha256": request["artifact_sha256"], "assessment_request_sha256": wrapper.sha256_bytes(request_raw),
            "qualification_lock_sha256": request["qualification_lock_sha256"],
            "toolchains_lock_sha256": request["toolchains_lock_sha256"],
            "static_assessment_tool": self.toolchains["mobile_static_assessment"],
            "assessed_at": request["assessed_at"],
            "trusted_time_proof_jws_sha256": request["trusted_time_proof_jws_sha256"],
            "redaction_evidence_sha256": wrapper.sha256_bytes(redaction_raw), "findings": [],
            "counts": {severity: 0 for severity in (*wrapper.SEVERITIES, "ALLOWLISTED")},
            "allowlist_matches": [], "outcome": "PASS",
        }
        return result, request, request_raw, redaction_raw

    def test_exact_static_profile_and_full_rule_inventory(self) -> None:
        wrapper.validate_policy(self.policy)
        wrapper.validate_config(self.config, self.rules)
        self.assertEqual(len(self.rules["files"]), 8)
        self.assertEqual(len(self.rules["rules"]), 715)
        self.assertEqual(
            collections.Counter(row["raw_severity"] for row in self.rules["rules"]),
            {"high": 34, "info": 592, "secure": 32, "unknown": 25, "warning": 32},
        )
        self.assertEqual(self.config["disabled_check_ids"], [])
        self.assertEqual(self.policy["allowlist"], [])

    def test_policy_config_and_rule_inventory_drift_rejects(self) -> None:
        policy = copy.deepcopy(self.policy)
        policy["allowlist"] = ["exception"]
        with self.assertRaisesRegex(wrapper.AssessmentError, "zero-allowlist"):
            wrapper.validate_policy(policy)
        config = copy.deepcopy(self.config)
        config["disabled_check_ids"] = [config["enabled_check_ids"][0]]
        with self.assertRaisesRegex(wrapper.AssessmentError, "activation"):
            wrapper.validate_config(config, self.rules)
        rules = copy.deepcopy(self.rules)
        rules["rules"].pop()
        with self.assertRaisesRegex(wrapper.AssessmentError, "activation"):
            wrapper.validate_config(self.config, rules)

    def test_required_no_shell_offline_command(self) -> None:
        self.assertEqual(self.command["argv"][0], "/opt/bgow/bin/mobsf-offline-assess")
        self.assertEqual(self.command["environment"], {})
        self.assertEqual(self.command["network"], "NONE_LOOPBACK_ONLY")
        self.assertTrue(self.command["read_only_rootfs"])
        self.assertEqual([row["target"] for row in self.command["mounts"]], sorted(row["target"] for row in self.command["mounts"]))
        self.assertEqual(len(self.command["mounts"]), 9)
        self.assertEqual(self.command["tmpfs"], ["/tmp", "/work"])

    def test_upstream_good_is_effective_secure_info(self) -> None:
        rule = next(row for row in self.rules["rules"] if row["rule_id"] == "ANDROID:android_rules:android_prevent_screenshot")
        self.assertEqual((rule["raw_severity"], rule["normalized_severity"]), ("secure", "INFO"))
        report = {
            "code_analysis": {
                "android_prevent_screenshot": {
                    "metadata": {"severity": "good", "description": "FLAG_SECURE is present"},
                    "files": {"src/MainActivity.kt": "17"},
                }
            }
        }
        findings, _removed = wrapper.normalize_report(report, "ANDROID", self.rules)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "INFO")
        self.assertEqual(findings[0]["rule_id"], rule["rule_id"])

    def test_unknown_emitted_rule_rejects(self) -> None:
        report = {
            "code_analysis": {
                "new_unpinned_rule": {
                    "metadata": {"severity": "high", "description": "new finding"},
                    "files": {"src/Main.kt": "4"},
                }
            }
        }
        with self.assertRaisesRegex(wrapper.AssessmentError, "unknown rule id"):
            wrapper.normalize_report(report, "ANDROID", self.rules)

    def test_unknown_native_severity_is_gating(self) -> None:
        niap = next(row for row in self.rules["rules"] if ":android_niap:" in row["rule_id"])
        self.assertEqual((niap["raw_severity"], niap["normalized_severity"]), ("unknown", "UNKNOWN"))

    def test_request_platform_filename_binding_rejects(self) -> None:
        request = self.request()
        request["artifact_filename"] = "renamed.apk"
        with self.assertRaisesRegex(wrapper.AssessmentError, "filename"):
            wrapper.validate_request(request)

    def test_generated_schemas_reject_unknown_and_wrong_qualification_owner(self) -> None:
        request = self.request()
        wrapper.validate_schema_instance(request, self.request_schema, "request")
        request["unexpected"] = "rejected"
        with self.assertRaisesRegex(wrapper.AssessmentError, "schema-unknown"):
            wrapper.validate_schema_instance(request, self.request_schema, "request")
        for platform, filename, owner in (
            ("ANDROID", "android-qualification-v1.schema.json", "BGOW-001.48"),
            ("IOS", "apple-development-signing-v1.schema.json", "BGOW-001.49"),
        ):
            with self.subTest(platform=platform):
                schema = json.loads((ROOT / "packages/contracts/generated/implementation-locks" / filename).read_bytes())
                qualification = schema_example(schema, [0])
                wrapper.validate_schema_instance(qualification, schema, f"{platform} qualification")
                self.assertEqual(qualification["owner_task"], owner)
                qualification["owner_task"] = "BGOW-001.02"
                with self.assertRaisesRegex(wrapper.AssessmentError, "schema const"):
                    wrapper.validate_schema_instance(qualification, schema, f"{platform} qualification")

    def test_trusted_time_exact_profile_and_negative_matrix(self) -> None:
        request = self.request()
        wrapper.validate_trusted_time(trusted_time_proof(request), request)
        cases = {
            "wrong algorithm": trusted_time_proof(request, header={"alg": "EdDSA"}),
            "extra header": trusted_time_proof(request, header={"extra": "x"}),
            "wrong challenge size": trusted_time_proof(request, payload={"client_challenge": encoded("short")}),
            "wrong expiry": trusted_time_proof(request, payload={"expires_at": "2026-01-01T00:01:01Z"}),
            "unsafe sequence": trusted_time_proof(request, payload={"anchor_sequence": wrapper.JSON_SAFE_INTEGER + 1}),
            "high-S": trusted_time_proof(
                request,
                signature=(1).to_bytes(32, "big") + (wrapper.P256_ORDER // 2 + 1).to_bytes(32, "big"),
            ),
        }
        for label, proof in cases.items():
            with self.subTest(label=label), self.assertRaises(wrapper.AssessmentError):
                wrapper.validate_trusted_time(proof, request)

    def test_trusted_time_wire_size_is_exactly_bounded(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "proof.jws"
            path.write_bytes(b"x" * (wrapper.MAX_TRUSTED_TIME_PROOF_BYTES + 1))
            with self.assertRaisesRegex(wrapper.AssessmentError, "byte limit"):
                wrapper.require_regular(path, maximum_bytes=wrapper.MAX_TRUSTED_TIME_PROOF_BYTES)

    def test_runtime_environment_is_exact_and_does_not_inherit(self) -> None:
        with mock.patch.dict(os.environ, {"BGOW_INJECTED": "bad", "PATH": "/attacker", "JAVA_HOME": "/attacker"}):
            environment, _ = wrapper.sanitized_mobsf_environment(Path("/work/home"), 1800)
        self.assertNotIn("BGOW_INJECTED", environment)
        self.assertEqual(environment["PATH"], wrapper.MOBSF_PATH)
        self.assertEqual(environment["JAVA_HOME"], "/jdk-22.0.2")
        self.assertEqual((wrapper.PYTHON, wrapper.GUNICORN), ("/usr/local/bin/python3", "/usr/local/bin/gunicorn"))

    def test_startup_readiness_failure_stops_started_process(self) -> None:
        process = mock.Mock()
        with tempfile.TemporaryDirectory() as directory:
            work_root = Path(directory) / "work"
            work_root.mkdir()
            with (
                mock.patch.object(wrapper, "WORK_ROOT", work_root),
                mock.patch.object(wrapper, "run_checked"),
                mock.patch.object(wrapper.subprocess, "Popen", return_value=process),
                mock.patch.object(wrapper.time, "monotonic", side_effect=[0.0, 2.0]),
                mock.patch.object(wrapper, "stop_process") as stop_process,
            ):
                with self.assertRaisesRegex(wrapper.AssessmentError, "startup timed out"):
                    wrapper.start_mobsf(1)
            stop_process.assert_called_once_with(process)

    def test_stop_process_escalates_to_kill_and_confirms_group_absence(self) -> None:
        process = mock.Mock()
        process.pid = 4242
        process.poll.return_value = None
        process.wait.side_effect = [
            wrapper.subprocess.TimeoutExpired("MobSF", wrapper.TERM_TIMEOUT_SECONDS),
            0,
        ]
        with mock.patch.object(
            wrapper.os, "killpg", side_effect=[None, None, ProcessLookupError()]
        ) as killpg:
            wrapper.stop_process(process)
        self.assertEqual(
            killpg.call_args_list,
            [
                mock.call(4242, wrapper.signal.SIGTERM),
                mock.call(4242, wrapper.signal.SIGKILL),
                mock.call(4242, 0),
            ],
        )

    def test_stop_process_rejects_unconfirmed_term_and_kill(self) -> None:
        process = mock.Mock()
        process.pid = 4242
        process.poll.return_value = None
        process.wait.side_effect = [
            wrapper.subprocess.TimeoutExpired("MobSF", wrapper.TERM_TIMEOUT_SECONDS),
            wrapper.subprocess.TimeoutExpired("MobSF", wrapper.KILL_TIMEOUT_SECONDS),
        ]
        with (
            mock.patch.object(wrapper.os, "killpg") as killpg,
            self.assertRaisesRegex(wrapper.AssessmentError, "exit was not confirmed"),
        ):
            wrapper.stop_process(process)
        self.assertEqual(
            killpg.call_args_list,
            [
                mock.call(4242, wrapper.signal.SIGTERM),
                mock.call(4242, wrapper.signal.SIGKILL),
            ],
        )

    def execute_cleanup_fixture(
        self, directory: str,
    ) -> tuple[argparse.Namespace, Path, Path, mock.Mock]:
        root = Path(directory)
        output_directory = root / "output"
        output_directory.mkdir()
        output = output_directory / "result.json"
        args = argparse.Namespace(
            config=root / "config.json",
            policy=root / "policy.json",
            rules=root / "rules.json",
            input=root / "artifact.apk",
            request=root / "request.json",
            qualification_lock=root / "qualification.json",
            toolchains_lock=root / "toolchains.json",
            trusted_time_proof=root / "time.jws",
            output=output,
        )
        process = mock.Mock()
        process.pid = 4242
        return args, root / "work", output_directory, process

    def execute_with_mocked_scan(
        self, args: argparse.Namespace, work_root: Path, process: mock.Mock,
        *, stop_error: Exception | None = None, deletion_error: Exception | None = None,
        produce_outputs: mock.Mock | None = None,
    ) -> None:
        config = {"limits": {"timeout_seconds": 1, "maximum_raw_report_bytes": 1024}}
        request = {"artifact_filename": "artifact.apk", "artifact_sha256": "0" * 64}
        jcs_values = [
            ({}, b"policy"), (config, b"config"), ({}, b"rules"), (request, b"request"),
            ({}, b"qualification"), ({}, b"toolchains"),
        ]
        if produce_outputs is None:
            produce_outputs = mock.Mock()
        patches = [
            mock.patch.object(wrapper, "WORK_ROOT", work_root),
            mock.patch.object(wrapper, "load_embedded_schema", return_value=({}, b"schema")),
            mock.patch.object(wrapper, "load_jcs", side_effect=jcs_values),
            mock.patch.object(wrapper, "require_regular", return_value=b"proof"),
            mock.patch.object(
                wrapper, "validate_lock_and_inputs",
                return_value=self.toolchains["mobile_static_assessment"],
            ),
            mock.patch.object(wrapper, "copy_artifact_to_tmpfs", return_value=args.input),
            mock.patch.object(wrapper, "start_mobsf", return_value=(process, "api-key")),
            mock.patch.object(wrapper, "upload_artifact", return_value={}),
            mock.patch.object(wrapper, "run_scan", return_value=({}, b"raw-report")),
            mock.patch.object(wrapper, "stop_process", side_effect=stop_error),
            mock.patch.object(wrapper, "produce_outputs", produce_outputs),
        ]
        if deletion_error is not None:
            patches.append(mock.patch.object(wrapper.shutil, "rmtree", side_effect=deletion_error))
        with contextlib.ExitStack() as stack:
            for patch in patches:
                stack.enter_context(patch)
            wrapper.execute(args)

    def test_termination_failure_still_deletes_work_root_and_publishes_nothing(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            args, work_root, output_directory, process = self.execute_cleanup_fixture(directory)
            produce_outputs = mock.Mock()
            with self.assertRaisesRegex(wrapper.AssessmentError, "process termination"):
                self.execute_with_mocked_scan(
                    args, work_root, process,
                    stop_error=wrapper.AssessmentError("injected termination failure"),
                    produce_outputs=produce_outputs,
                )
            self.assertFalse(work_root.exists())
            self.assertEqual(list(output_directory.iterdir()), [])
            produce_outputs.assert_not_called()

    def test_deletion_failure_rejects_without_partial_publication(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            args, work_root, output_directory, process = self.execute_cleanup_fixture(directory)
            produce_outputs = mock.Mock()
            with self.assertRaisesRegex(wrapper.AssessmentError, "work-root deletion"):
                self.execute_with_mocked_scan(
                    args, work_root, process,
                    deletion_error=OSError("injected deletion failure"),
                    produce_outputs=produce_outputs,
                )
            self.assertTrue(work_root.exists())
            self.assertEqual(list(output_directory.iterdir()), [])
            produce_outputs.assert_not_called()

    def test_result_schema_and_semantic_tampering_rejects(self) -> None:
        result, request, request_raw, redaction_raw = self.empty_result()
        wrapper.validate_normalized_result(
            result, self.result_schema, request, request_raw,
            self.toolchains["mobile_static_assessment"], redaction_raw,
        )
        tampered_counts = copy.deepcopy(result)
        tampered_counts["counts"]["INFO"] = 1
        with self.assertRaisesRegex(wrapper.AssessmentError, "counts"):
            wrapper.validate_normalized_result(
                tampered_counts, self.result_schema, request, request_raw,
                self.toolchains["mobile_static_assessment"], redaction_raw,
            )
        unknown_field = copy.deepcopy(result)
        unknown_field["unexpected"] = True
        with self.assertRaisesRegex(wrapper.AssessmentError, "schema-unknown"):
            wrapper.validate_normalized_result(
                unknown_field, self.result_schema, request, request_raw,
                self.toolchains["mobile_static_assessment"], redaction_raw,
            )
        with_finding = copy.deepcopy(result)
        location = {"kind": "FILE", "path": "src/Main.kt", "line": 7, "column": 0}
        projection = {
            "domain": "BGOW_MOBSF_FINDING_V1", "platform": request["platform"],
            "rule_id": "ANDROID:test:rule", "location": location, "message_sha256": "5" * 64,
        }
        with_finding["findings"] = [{
            "finding_id": wrapper.sha256_bytes(wrapper.canonical_bytes(projection)),
            "rule_id": projection["rule_id"], "severity": "INFO", "location": location,
            "message_sha256": projection["message_sha256"], "evidence_sha256": "6" * 64,
            "disposition": "UNALLOWLISTED",
        }]
        with_finding["counts"]["INFO"] = 1
        wrapper.validate_normalized_result(
            with_finding, self.result_schema, request, request_raw,
            self.toolchains["mobile_static_assessment"], redaction_raw,
        )
        wrong_id = copy.deepcopy(with_finding)
        wrong_id["findings"][0]["finding_id"] = "7" * 64
        with self.assertRaisesRegex(wrapper.AssessmentError, "finding_id projection"):
            wrapper.validate_normalized_result(
                wrong_id, self.result_schema, request, request_raw,
                self.toolchains["mobile_static_assessment"], redaction_raw,
            )
        unsafe_location = copy.deepcopy(with_finding)
        unsafe_location["findings"][0]["location"]["line"] = wrapper.JSON_SAFE_INTEGER + 1
        with self.assertRaisesRegex(wrapper.AssessmentError, "schema maximum"):
            wrapper.validate_normalized_result(
                unsafe_location, self.result_schema, request, request_raw,
                self.toolchains["mobile_static_assessment"], redaction_raw,
            )
        self.assertEqual(wrapper.location_number(wrapper.JSON_SAFE_INTEGER), wrapper.JSON_SAFE_INTEGER)
        with self.assertRaisesRegex(wrapper.AssessmentError, "JSON-safe"):
            wrapper.location_number(wrapper.JSON_SAFE_INTEGER + 1)

    def test_redaction_evidence_tampering_rejects(self) -> None:
        request = self.request()
        raw_report = b"raw"
        policy_raw = wrapper.canonical_bytes(self.policy)
        evidence = {
            "schema_version": 1, "profile_id": wrapper.PROFILE_ID, "run_id": request["run_id"],
            "artifact_sha256": request["artifact_sha256"], "raw_report_sha256": wrapper.sha256_bytes(raw_report),
            "policy_sha256": wrapper.sha256_bytes(policy_raw), "applied_rule_ids": list(wrapper.REDACTION_RULES),
            "removed_value_sha256": ["4" * 64], "outcome": "PASS",
        }
        wrapper.validate_redaction_evidence(evidence, request, raw_report, policy_raw)
        evidence["removed_value_sha256"] = ["4" * 64, "4" * 64]
        with self.assertRaisesRegex(wrapper.AssessmentError, "sorted unique"):
            wrapper.validate_redaction_evidence(evidence, request, raw_report, policy_raw)

    def test_validate_lock_and_inputs_accepts_committed_toolchains_lock_and_rejects_drift(self) -> None:
        toolchains_raw = (ROOT / "scripts/build/toolchains.lock.json").read_bytes()
        toolchains = wrapper.parse_json(toolchains_raw, jcs=True, label="toolchains lock")
        policy_raw = (ASSESSMENT_DIR / "mobsf-policy-v1.jcs.json").read_bytes()
        config_raw = (ASSESSMENT_DIR / "mobsf-config-v1.jcs.json").read_bytes()
        rules_raw = (ASSESSMENT_DIR / "mobsf-rule-data-v1.jcs.json").read_bytes()
        request_schema_raw = (
            ROOT / "packages/contracts/generated/evidence/mobile-static-assessment-request-v1.schema.json"
        ).read_bytes()
        result_schema_raw = (
            ROOT / "packages/contracts/generated/evidence/mobile-static-assessment-result-v1.schema.json"
        ).read_bytes()
        android_schema = json.loads(
            (ROOT / "packages/contracts/generated/implementation-locks/android-qualification-v1.schema.json").read_bytes()
        )
        ios_schema = json.loads(
            (ROOT / "packages/contracts/generated/implementation-locks/apple-development-signing-v1.schema.json").read_bytes()
        )
        qualification_schemas = {"ANDROID": android_schema, "IOS": ios_schema}
        real_file_sha256 = wrapper.file_sha256

        def run_validation(toolchains_obj: dict[str, object], raw_bytes: bytes | None = None) -> dict[str, object]:
            lock_bytes = wrapper.canonical_bytes(toolchains_obj) if raw_bytes is None else raw_bytes
            with tempfile.TemporaryDirectory() as directory:
                artifact = Path(directory) / "android-wallet-apk.apk"
                artifact.write_bytes(b"synthetic-apk-payload")
                artifact_sha = wrapper.sha256_bytes(artifact.read_bytes())
                qualification = schema_example(android_schema, [0])
                qualification["run_id"] = "A" * 22
                qualification["toolchains_lock_sha256"] = wrapper.sha256_bytes(lock_bytes)
                qualification["baseline_versions_lock_sha256"] = toolchains["baseline_versions_lock_sha256"]
                qualification["static_assessment_tool"] = copy.deepcopy(toolchains["mobile_static_assessment"])
                qualification_raw = wrapper.canonical_bytes(qualification)
                request = self.request()
                request["artifact_sha256"] = artifact_sha
                request["toolchains_lock_sha256"] = wrapper.sha256_bytes(lock_bytes)
                request["qualification_lock_sha256"] = wrapper.sha256_bytes(qualification_raw)
                proof_raw = trusted_time_proof(request)
                request["trusted_time_proof_jws_sha256"] = wrapper.sha256_bytes(proof_raw)
                request_raw = wrapper.canonical_bytes(request)

                def fake_file_sha256(path: Path, maximum_bytes: int | None = None) -> tuple[str, int]:
                    rel = path.as_posix().lstrip("/")
                    if rel in wrapper.RULE_FILE_HASHES:
                        return wrapper.RULE_FILE_HASHES[rel], 1
                    return real_file_sha256(path, maximum_bytes)

                with (
                    mock.patch.object(wrapper, "EMBEDDED_COMMAND", ASSESSMENT_DIR / "mobsf-command-v1.jcs.json"),
                    mock.patch.object(wrapper, "file_sha256", side_effect=fake_file_sha256),
                ):
                    return wrapper.validate_lock_and_inputs(
                        request, request_raw, qualification, qualification_raw,
                        toolchains_obj, lock_bytes, proof_raw, artifact,
                        self.policy, policy_raw, self.config, config_raw,
                        self.rules, rules_raw, self.request_schema,
                        request_schema_raw, result_schema_raw, qualification_schemas,
                    )

        validated_tool = run_validation(toolchains, toolchains_raw)
        self.assertEqual(validated_tool, toolchains["mobile_static_assessment"])

        missing_af = copy.deepcopy(toolchains)
        del missing_af["android_foundation"]
        with self.assertRaisesRegex(wrapper.AssessmentError, "exact fields drift"):
            run_validation(missing_af)

        tampered_af = copy.deepcopy(toolchains)
        tampered_af["android_foundation"]["owner_task"] = "BGOW-999.99"
        with self.assertRaisesRegex(wrapper.AssessmentError, "android_foundation"):
            run_validation(tampered_af)

        stale_five_rows = copy.deepcopy(toolchains)
        stale_five_rows["toolchains"] = [
            {k: row[k] for k in ("artifact_sha256", "tool_id", "version")}
            for row in stale_five_rows["toolchains"]
            if row["tool_id"] in {"GO", "GRADLE", "NODE", "NPM", "TEMURIN_JDK"}
        ]
        with self.assertRaisesRegex(wrapper.AssessmentError, "toolchain set"):
            run_validation(stale_five_rows)

        extra_field = copy.deepcopy(toolchains)
        extra_field["unexpected"] = "rejected"
        with self.assertRaisesRegex(wrapper.AssessmentError, "exact fields drift"):
            run_validation(extra_field)


if __name__ == "__main__":
    unittest.main()
