#!/usr/bin/env python3
"""Emit exact-candidate live provider and explicit producer-pending subresults.

Each source probe remains a focused result. A registry row is written only when
its own named assertions and native exit are present. Seven temporal rows stay
PENDING_PRODUCER with separate non-live capability proof, never live PASS.
"""

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess

from registry_smoke import (CONTRACT_LABELS, IMAGE_CLASS_DRIVES, ROOT, PENDING_PRODUCER,
                            contract_classes, contract_image, control_labels, digest, registry,
                            require_exact_parent, require_superseded)


# Paths are relative to drive/. A suffix after ':' is a named assertion in
# tests, or a named control in controls for the two-JVM token restart drive.
RUNTIME = {
    1: ("runtime-core.json:normal_svid_mtls_opaque_sign",
        "runtime-extended.json:ckm_eddsa_mtls_sign_verify"),
    2: ("runtime-client_closure.json:hostile_wrapper_module_token_pin_access_refused",
        "runtime-client_closure.json:shipped_image_hostile_wrapper_module_present_token_pin_unreachable",
        "runtime-partition_escape.json:workload_broker_only_workload_token_visible"),
    3: ("runtime-openbao_route.json:openbao_seal_plugin_has_no_general_signing_route",),
    4: ("runtime-core.json:bootstrap_broker_token",
        "runtime-openbao.json:openbao_issued_workload_pin_booted_normal_broker",
        "seal-pin.json:cold_start_auto_unseal", "seal-pin.json:openbao_image_sees_seal_token"),
    5: ("seal-pin.json:same_run_restart_auto_unseal", "seal-pin.json:pin_0600_tmpfs",
        "seal-pin.json:pin_absent_from_process_env_args_logs"),
    6: ("wrong-seal-pin.json:wrong_0600_tmpfs_pin_refused",
        "wrong-seal-pin.json:lost_pin_refused_without_old_run_recovery",
        "wrong-seal-pin.json:fresh_run_new_seal_token_and_pin_unsealed"),
    7: ("runtime-partition_escape.json:initializer_nonseal_volume_refused",
        "runtime-partition_escape.json:seal_plugin_no_general_sign_route",
        "runtime-partition_escape.json:workload_broker_only_workload_token_visible"),
    8: ("edge-tls.json:tls13_p256_certificate_verify_from_edge_token",
        "edge-tls.json:edge_no_other_token_or_pin_exposure",
        "edge-tls.json:tls13_p256_certificate_verify_after_worker_reload"),
    9: ("edge-tls.json:missing_edge_pin_fails_new_tls_handshake",
        "edge-tls.json:missing_edge_provider_fails_new_tls_handshake",
        "edge-tls.json:missing_edge_token_fails_new_tls_handshake",
        "edge-tls.json:missing_edge_key_fails_new_tls_handshake"),
}

# Only rows with a source-backed causal provider assertion are listed. A
# missing entry is an explicit blocker, not a synthetic or inherited PASS.
PROVIDER = {
    1: ("runtime-extended.json:wrong_purpose_refused",
        "runtime-extended.json:cross_token_key_refused"),
    2: ("key-uniqueness/RESULT.json:unknown_class_owner_domain_refused",),
    3: ("edge-tls.json:edge_no_other_token_or_pin_exposure",
        "runtime-partition_escape.json:workload_broker_only_workload_token_visible"),
    4: ("runtime-witness_partition.json:cross_witness_key_and_identity_refused",
        "runtime-witness_partition.json:witness_project_external_purpose_refused"),
    7: ("runtime-core.json:distinct_logical_and_version_key_ids",),
    9: ("runtime-core.json:exact_supply_chain_artefact_key_binding_inventory",),
    10: ("runtime-core.json:bootstrap_tls_private_destroyed",
         "runtime-core.json:reused_credential_refused"),
    11: ("runtime-witness_partition.json:witness_catalogue_matches_live_token_object_inventory",),
    12: ("envelope-token/RESULT.json:ambiguous decrypt overlap startup refusal",
         "envelope-token/RESULT.json:excess decrypt overlap startup refusal",
         "envelope-restart/RESULT.json:overlap-expiry refusal"),
    13: ("runtime-envelope.json:client_only_mtls_token_aead30_envelope_and_refusals",
         "runtime-envelope.json:client_only_export_opcode_refused",
         "envelope-token/RESULT.json:token AEAD-30 opaque encrypt/decrypt"),
    14: ("runtime-core.json:wrong_workload_refused",
         "runtime-extended.json:wrong_purpose_refused",
         "runtime-extended.json:wrong_domain_refused",
         "runtime-extended.json:cross_token_key_refused"),
    15: ("key-uniqueness/RESULT.json:distinct_wia_ka_token_keys_per_purpose",),
    16: ("key-uniqueness/RESULT.json:fresh_run_reseed_changes_both_token_keys",),
    17: ("envelope-restart/RESULT.json:same-version nonce reuse refusal",),
    19: ("envelope-restart/RESULT.json:distinct maker/checker refusal",),
    21: ("envelope-restart/RESULT.json:overlap-expiry refusal",),
    22: ("key-uniqueness/RESULT.json:missing_provider_refused_without_fallback_and_same_token_restored",),
    23: ("runtime-client_closure.json:hostile_wrapper_module_token_pin_access_refused",
         "runtime-client_closure.json:shipped_image_hostile_wrapper_module_present_token_pin_unreachable"),
    24: ("runtime-openbao_route.json:openbao_seal_plugin_has_no_general_signing_route",),
    25: ("runtime-partition_escape.json:initializer_nonseal_volume_refused",
         "runtime-partition_escape.json:seal_plugin_no_general_sign_route"),
    26: ("seal-pin.json:pin_0600_tmpfs", "wrong-seal-pin.json:no_seal_pin_in_inspect_logs_or_process"),
    27: ("wrong-seal-pin.json:wrong_0600_tmpfs_pin_refused",
         "wrong-seal-pin.json:lost_pin_refused_without_old_run_recovery",
         "wrong-seal-pin.json:fresh_run_new_seal_token_and_pin_unsealed"),
    30: ("runtime-witness_partition.json:six_distinct_project_and_external_witness_keys",),
    31: ("runtime-witness_partition.json:c2sp_class_id_version_timestamp_signing_inventory",),
    32: ("runtime-witness_partition.json:three_witness_token_pin_and_public_key_partitions",
         "runtime-witness_partition.json:cross_witness_key_and_identity_refused"),
    33: ("profile-refusal.json:non_synthetic_profile_refused_before_token_access",
         "profile-refusal.json:missing_profile_selection_refused_no_default",
         "profile-refusal.json:unknown_profile_selection_refused"),
}

def canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def checked_probe(drive: Path, reference: str, broker_manifest_digest: str) -> dict:
    relative, separator, assertion = reference.partition(":")
    if not separator or not re.fullmatch(r"[A-Za-z0-9_.\-/]+", relative):
        raise ValueError(f"invalid probe mapping {reference}")
    path = drive / relative
    if not path.is_file() or path.is_symlink() or not path.resolve().is_relative_to(drive.resolve()):
        raise ValueError(f"missing exact live probe {path}")
    result = json.loads(path.read_text())
    if result.get("result") != "PASS":
        raise ValueError(f"live probe is not a complete PASS: {path}")
    teardown = result.get("teardown")
    if isinstance(teardown, dict):
        if teardown.get("result") != "PASS" and not (teardown and all(value is True for value in teardown.values())):
            raise ValueError(f"probe teardown failed: {path}")
    elif teardown != "PASS":
        raise ValueError(f"probe teardown is missing: {path}")
    exit_path = drive / (relative.split("/")[0].removesuffix(".json") + ".exit")
    if exit_path.is_symlink() or not exit_path.is_file() or exit_path.read_text() != "0\n":
        raise ValueError(f"probe native exit is missing or nonzero: {exit_path}")
    tests = result.get("tests", {})
    controls = result.get("controls", [])
    if assertion == "pin_0600_tmpfs":
        if result.get("pin_file_mode") != "0600" or result.get("pin_file_fs") != "tmpfs":
            raise ValueError(f"probe lacks exact PIN file mode and filesystem: {path}")
    elif assertion == "result":
        if result["result"] != "PASS":
            raise ValueError(f"probe has no complete named positive: {path}")
    elif (tests.get(assertion) != "PASS" and result.get(assertion) != "PASS"
          and assertion not in controls):
        raise ValueError(f"probe lacks the mapped named assertion: {reference}")
    for key, value in result.items():
        if key.endswith("_exit") and isinstance(value, int) and value != 0:
            raise ValueError(f"probe has nonzero native {key}: {path}")
    run_id = result.get("run_id")
    if not isinstance(run_id, str) or not run_id:
        raise ValueError(f"probe has no run identity: {path}")
    control = {"path": str(path), "sha256": digest(path), "run_id": run_id,
               "assertion": assertion, "observed": "PASS", "native_exit_path": str(exit_path),
               "native_exit_sha256": digest(exit_path)}
    drive_name = Path(relative).parts[0]
    if drive_name in IMAGE_CLASS_DRIVES:
        classes = result.get("image_production_classes_sha256")
        if not isinstance(classes, str) or not re.fullmatch(r"[0-9a-f]{64}", classes):
            raise ValueError(f"probe lacks the executed shipped-image class digest: {path}")
        control["image_production_classes_sha256"] = classes
        # The class tree was recomputed from the image the drive ran; that must be the manifest's broker image.
        if result.get("broker_image_manifest_digest") != broker_manifest_digest:
            raise ValueError(f"probe ran an image that is not the manifest's broker image: {path}")
        control["broker_image_manifest_digest"] = broker_manifest_digest
    labels = control_labels(drive_name, result)
    if labels:
        control["input_labels"] = labels
    return control


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--evidence", type=Path, required=True)
    parser.add_argument("--candidate", required=True)
    args = parser.parse_args()
    if not args.evidence.is_absolute() or not re.fullmatch(r"[0-9a-f]{40}", args.candidate):
        raise ValueError("absolute evidence and exact candidate are required")
    require_exact_parent(args.candidate,
                         subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
                         subprocess.check_output(["git", "rev-parse", "HEAD^"], cwd=ROOT, text=True).strip())
    if subprocess.check_output(["git", "status", "--porcelain", "--untracked-files=all"], cwd=ROOT):
        raise ValueError("candidate checkout is dirty")
    manifest = json.loads((args.evidence / "manifest.json").read_text())
    if manifest.get("candidate") != args.candidate:
        raise ValueError("image/config manifest is not candidate-bound")
    require_superseded(manifest)
    runtime, negative, obligations, owners = registry()
    missing = [f"runtime {i:02d}" for i in range(1, 10) if i not in RUNTIME]
    if set(PROVIDER) | set(PENDING_PRODUCER) != set(range(1, 34)) or set(PROVIDER) & set(PENDING_PRODUCER):
        raise ValueError("provider mapping is not exactly 26 live plus seven producer-pending rows")
    missing += [f"provider {i:02d} {name}" for i, name in enumerate(negative, 1)
                if i not in PROVIDER and i not in PENDING_PRODUCER]
    if missing:
        raise ValueError("uncovered causal provider rows: " + "; ".join(missing))
    pending_rows = []
    for kind, names, specs in (("runtime", runtime, RUNTIME), ("provider", negative, PROVIDER)):
        for index, name in enumerate(names, 1):
            if kind == "provider" and index in PENDING_PRODUCER:
                continue
            controls = [checked_probe(args.evidence / "drive", reference, manifest["images"]["broker"]["manifest_digest"])
                        for reference in specs[index]]
            source = {"candidate": args.candidate, "kind": kind, "index": index, "name": name,
                      "controls": controls, "baseline_sha256": manifest["baseline_sha256"],
                      "config_sha256": manifest["config_sha256"],
                      "image_set_sha256": manifest["image_set_sha256"]}
            log = args.evidence / "trace" / kind / f"{index:02d}.json"
            row = {"candidate": args.candidate, "baseline_sha256": manifest["baseline_sha256"],
                   "config_sha256": manifest["config_sha256"],
                   "image_set_sha256": manifest["image_set_sha256"],
                   "index": index, "name": name, "provider_result": "PASS",
                   "exit_code": 0, "teardown": "PASS",
                   "run_id": ",".join(control["run_id"] for control in controls),
                   "attempt": obligations[index - 1] if kind == "provider" else name,
                   "expected": "each listed exact live causal assertion succeeds with native exit 0 and teardown",
                   "actual": "; ".join(control["assertion"] + "=PASS" for control in controls),
                   "reason": "source-bound named control with exact run and native-exit digest",
                   "log_path": str(log), "log_sha256": hashlib.sha256(canonical(source) + b"\n").hexdigest()}
            classes = {c["image_production_classes_sha256"] for c in controls if "image_production_classes_sha256" in c}
            if len(classes) > 1:
                raise ValueError(f"{kind} {index:02d} controls executed different shipped-image class trees")
            row["executed_image_classes_sha256"] = next(iter(classes)) if classes else None
            row["broker_image_manifest_digest"] = manifest["images"]["broker"]["manifest_digest"] if classes else None
            row["input_labels"] = sorted({label for c in controls for label in c.get("input_labels", [])}) or None
            if kind == "provider":
                row["later_owners"] = sorted(owners[index - 1])
                row["state"] = "PENDING_CONSUMER" if owners[index - 1] else "LIVE_PASS"
                if owners[index - 1]:
                    row["missing_consumer_action"] = (
                        "accepted causal consumer subresult from " + ",".join(sorted(owners[index - 1])))
            pending_rows.append((log, source, args.evidence / kind / f"{index:02d}.json", row))
    contract_path = args.evidence / "drive" / "temporal-contract.json"
    if contract_path.is_symlink() or not contract_path.is_file():
        raise ValueError("seven non-live temporal contract controls are absent")
    contract = json.loads(contract_path.read_text())
    if (contract.get("candidate") != args.candidate or
            contract.get("result") != "NON_LIVE_CONTRACT_ONLY" or
            contract.get("native_exit") != 0 or contract.get("teardown") != "PASS" or
            set(contract.get("controls", {})) != {f"{i:02d}" for i in PENDING_PRODUCER} or
            any(value != "PASS" for value in contract["controls"].values())):
        raise ValueError("seven complete candidate-bound non-live temporal controls are absent")
    contract_digest = contract_classes(contract)
    if contract_image(contract) != manifest["images"]["broker"]["manifest_digest"]:
        raise ValueError("the non-live temporal controls ran an image that is not the manifest's broker image")
    contract_exit = args.evidence / "drive" / "temporal-contract.exit"
    if contract_exit.is_symlink() or not contract_exit.is_file() or contract_exit.read_text() != "0\n":
        raise ValueError("non-live temporal contract native exit is absent")
    for index, (producer, missing_input) in PENDING_PRODUCER.items():
        source = {"candidate": args.candidate, "kind": "provider", "index": index,
                  "name": negative[index - 1], "non_live_contract_path": str(contract_path),
                  "non_live_contract_sha256": digest(contract_path),
                  "non_live_exit_sha256": digest(contract_exit),
                  "executed_image_classes_sha256": contract_digest, "input_labels": CONTRACT_LABELS,
                  "broker_image_manifest_digest": contract_image(contract),
                  "baseline_sha256": manifest["baseline_sha256"],
                  "config_sha256": manifest["config_sha256"],
                  "image_set_sha256": manifest["image_set_sha256"]}
        log = args.evidence / "trace" / "provider" / f"{index:02d}.json"
        row = {"candidate": args.candidate, "baseline_sha256": manifest["baseline_sha256"],
               "config_sha256": manifest["config_sha256"],
               "image_set_sha256": manifest["image_set_sha256"],
               "index": index, "name": negative[index - 1],
               "provider_result": "PENDING_PRODUCER", "state": "PENDING_PRODUCER",
               "later_provider_owner": producer, "missing_authenticated_input": missing_input,
               "non_live_contract_path": str(contract_path),
               "non_live_contract_sha256": digest(contract_path),
               "non_live_contract_exit_sha256": digest(contract_exit),
               "executed_image_classes_sha256": contract_digest, "input_labels": CONTRACT_LABELS,
               "broker_image_manifest_digest": contract_image(contract),
               "later_owners": sorted(owners[index - 1]),
               "attempt": obligations[index - 1], "log_path": str(log),
               "log_sha256": hashlib.sha256(canonical(source) + b"\n").hexdigest()}
        pending_rows.append((log, source, args.evidence / "provider" / f"{index:02d}.json", row))
    # All 9+26 live inputs and seven explicit contract inputs passed before output.
    for log, source, row_path, row in pending_rows:
        log.parent.mkdir(parents=True, exist_ok=True)
        row_path.parent.mkdir(parents=True, exist_ok=True)
        with log.open("x") as output:
            output.write(canonical(source).decode() + "\n")
        with row_path.open("x") as output:
            json.dump(row, output, indent=2, sort_keys=True)
            output.write("\n")
    print(json.dumps({"candidate": args.candidate, "runtime_live": 9, "provider_live": 26,
                      "provider_pending_producer": 7,
                      "pending_consumer": sum(bool(owners[i]) for i in range(33))}, sort_keys=True))


if __name__ == "__main__":
    main()
