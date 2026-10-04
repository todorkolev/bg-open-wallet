#!/usr/bin/env python3
"""Fail-closed verifier for the task-local, live OPS-KEYS smoke receipts."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess


ROOT = Path(__file__).resolve().parents[2]
BASELINE = ROOT / "baseline/test-profiles/onboarding-synthetic-v1.yaml"
TASK = next((ROOT / "backlog/tasks").glob("bgow-001.151 - *.md"))
# The ONE parent pin of every gate and registry consumer (smoke.sh, prepare_registry_manifest.py, emit_registry.py and
# this file): the BGOW-001.169 attempt-1 checkpoint A, directly before the candidate C.
BASE = "66abb914b1432669d32400699ae82cdaaa10aa7a"
PRODUCER_TASK = "BGOW-001.169"
# The accepted BGOW-001.168 registry (candidate C4 b63c6999 on A4 1fe3934f) that the re-emitted producer set
# supersedes (AC 9; it superseded the .151 registry). The digests are those of its accepted smoke-c3 receipts:
# manifest_sha256 is the canonical-JSON digest prepare_registry_manifest.py prints, manifest_file_sha256 the bytes of its
# manifest.json, and registry_result_sha256 the registry digest the .168 Final Summary records for its smoke receipt.
SUPERSEDED = {
    "task": "BGOW-001.168",
    "candidate": "b63c69996995dc5f048394177279e4980d3b1bb8",
    "base": "1fe3934f4bfd34e0633324f7d92fc52e99714b9e",
    "manifest_sha256": "d3d3d1a59830fcfc0340a14328c0654ac1f291ee320587521c0ab3cf8009ccd3",
    "manifest_file_sha256": "11b68d26bca9114ade2ded3cd5259d6b6b687ddee579ac49e289706f272a5fba",
    "registry_result_sha256": "da262f8622694a44bfabfd6b29c48854a032c84c290b621a78c719c981893091",
    "image_set_sha256": "fde19bbbef9bef22f1568b23749931d4f79aeaaffb93ce6162d6d3ec2154e8f6",
    "config_sha256": "f79fda972b6987bed4b55f9fdca769ca6e3e9fae9eb4e7a31661b9d0dd28b5da",
    "broker_image_manifest_digest": "sha256:2407577d460ae448c56639084451e15cc0d86ca8a5bff69efe1a4ab2c65db52d",
}
PENDING_PRODUCER = {
    5: ("BGOW-001.134", "authenticated maximum referenced artefact expiry"),
    6: ("BGOW-001.45", "real release verification history and deletion attempt"),
    8: ("BGOW-001.134", "signed NEXT prepublication and non-current key-version attempt"),
    18: ("BGOW-001.134", "real signed expiry and disabled/revoked/destroyed key attempt"),
    20: ("BGOW-001.134", "real accepted trust projection chain through exact +24h cutover"),
    28: ("BGOW-001.134", "real final status/trust/time signer request at authenticated teardown"),
    29: ("BGOW-001.134", "real post-teardown private-use and reactivation attempt"),
}


# Drives whose result names the executed shipped-image production class tree, and the ones that construct the real
# broker with a test clock and nonce source (baseline injectable_clock_at_g2); rows built on them say so.
IMAGE_CLASS_DRIVES = ("envelope-token", "envelope-restart", "key-uniqueness")
INJECTED_DRIVES = {"envelope-token": ("INJECTED_TEST_CLOCK", "INJECTED_TEST_RNG"),
                   "envelope-restart": ("INJECTED_TEST_CLOCK", "INJECTED_TEST_RNG"),
                   "key-uniqueness": ("INJECTED_TEST_CLOCK",)}
# The seven non-live temporal controls run the real broker classes with an injected test clock.
CONTRACT_LABELS = ["INJECTED_TEST_CLOCK"]
# A runtime drive that opens its run through activate_run uses a task-local horizon, roots, lock and bootstrap
# (NON_LIVE_CONTRACT_ONLY): the canonical signed genesis and producers are BGOW-001.86/.134, never simulated as live.
SETUP_LABEL = "TASK_LOCAL_NON_LIVE_RUN_SETUP"


def control_labels(drive_name: str, result: dict) -> list[str]:
    """The input scope a control's result honestly carries: injected test inputs and/or a task-local run setup."""
    labels = list(INJECTED_DRIVES.get(drive_name, ()))
    if "task_local_run_inputs" in result:
        labels.append(SETUP_LABEL)
    return labels


def contract_classes(contract: dict) -> str:
    found = {mode.get("image_production_classes_sha256") for mode in contract.get("modes", {}).values()}
    if len(found) != 1 or not re.fullmatch(r"[0-9a-f]{64}", str(next(iter(found)))):
        raise ValueError("non-live temporal modes did not all execute one shipped-image class tree")
    return next(iter(found))


def contract_image(contract: dict) -> str:
    found = {mode.get("broker_image_manifest_digest") for mode in contract.get("modes", {}).values()}
    if len(found) != 1 or not re.fullmatch(r"sha256:[0-9a-f]{64}", str(next(iter(found)))):
        raise ValueError("non-live temporal modes did not all run one recorded broker image")
    return next(iter(found))


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def require_exact_parent(candidate: str, head: str, parent: str) -> None:
    """The one wrong-parent guard: C is HEAD, its parent is exactly the pinned BASE, and C is not BASE itself."""
    if not re.fullmatch(r"[0-9a-f]{40}", candidate) or candidate == BASE:
        raise ValueError("one committed candidate C directly after the pinned parent is required")
    if head != candidate or parent != BASE:
        raise ValueError("not exact pinned parent -> C")


def verified_superseded(directory: Path) -> dict[str, str]:
    """Qualify the accepted superseded smoke receipts in `directory` against SUPERSEDED, recomputing every digest."""
    files = {name: directory / name for name in ("manifest.json", "registry-result.json")}
    if not directory.is_absolute() or any(path.is_symlink() or not path.is_file() for path in files.values()):
        raise ValueError("superseded registry needs an absolute directory of regular manifest and registry files")
    manifest_bytes, result_bytes = (files[name].read_bytes() for name in ("manifest.json", "registry-result.json"))
    manifest, result = json.loads(manifest_bytes), json.loads(result_bytes)
    canonical = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()
    recomputed = {"manifest_file_sha256": hashlib.sha256(manifest_bytes).hexdigest(),
                  "manifest_sha256": hashlib.sha256(canonical).hexdigest(),
                  "registry_result_sha256": hashlib.sha256(result_bytes).hexdigest()}
    for name, value in recomputed.items():
        if value != SUPERSEDED[name]:
            raise ValueError(f"superseded registry {name} is not the accepted one")
    if (manifest.get("candidate"), manifest.get("base"), result.get("candidate")) != (
            SUPERSEDED["candidate"], SUPERSEDED["base"], SUPERSEDED["candidate"]):
        raise ValueError("superseded registry is not the accepted candidate on its base")
    broker = manifest.get("images", {}).get("broker", {}).get("manifest_digest")
    if (manifest.get("image_set_sha256"), result.get("image_set_sha256"), manifest.get("config_sha256"),
            result.get("config_sha256"), broker) != (
            SUPERSEDED["image_set_sha256"], SUPERSEDED["image_set_sha256"], SUPERSEDED["config_sha256"],
            SUPERSEDED["config_sha256"], SUPERSEDED["broker_image_manifest_digest"]):
        raise ValueError("superseded registry image or config set is not the accepted one")
    return dict(SUPERSEDED)


def require_superseded(manifest: dict) -> None:
    """The emitted manifest names exactly the accepted registry it supersedes, and its locator."""
    named = manifest.get("supersedes")
    locator = manifest.get("supersedes_locator")
    if named != SUPERSEDED or not isinstance(locator, str) or not Path(locator).is_absolute():
        raise ValueError("manifest does not name the accepted registry it supersedes")
    if manifest.get("task") != PRODUCER_TASK or manifest.get("base") != BASE:
        raise ValueError("manifest is not bound to this producer task and its pinned parent")


def registry() -> tuple[list[str], list[str], list[str], list[set[str]]]:
    baseline = BASELINE.read_text()
    task = TASK.read_text()
    runtime = re.search(r"    required_runtime_key_tests:\n((?:      - [A-Z0-9_]+\n)+)", baseline)
    negative = re.search(r"  negative_oracles:\n((?:    - [A-Z0-9_]+\n)+)", baseline)
    if runtime is None or negative is None:
        raise ValueError("baseline provider registry is missing")
    runtime_names = re.findall(r"^      - ([A-Z0-9_]+)$", runtime.group(1), re.M)
    negative_names = re.findall(r"^    - ([A-Z0-9_]+)$", negative.group(1), re.M)
    rows = re.findall(r"^\| (\d{2}) \| `([A-Z0-9_]+)` \| ([^|]+) \| ([^|]+) \|$", task, re.M)
    if len(runtime_names) != 9 or len(negative_names) != 33 or len(rows) != 33:
        raise ValueError("provider registry or reviewed owner matrix count changed")
    if [(int(number), name) for number, name, _, _ in rows] != list(enumerate(negative_names, 1)):
        raise ValueError("reviewed provider matrix differs from canonical baseline order")
    if any(not obligation.strip() for _, _, obligation, _ in rows):
        raise ValueError("reviewed provider obligation is empty")
    owners = []
    obligations = []
    for _, _, obligation, field in rows:
        obligations.append(obligation.strip())
        value = field.strip()
        owner_set = set() if value == "none" else set(value.split(","))
        if value != "none" and (not owner_set or any(not re.fullmatch(r"BGOW-001\.\d+", owner) for owner in owner_set)):
            raise ValueError("invalid reviewed consumer owner set")
        owners.append(owner_set)
    for index, (producer, _) in PENDING_PRODUCER.items():
        if "PENDING_PRODUCER" not in obligations[index - 1] or producer not in obligations[index - 1]:
            raise ValueError(f"provider {index:02d} producer-pending owner differs from reviewed task")
    return runtime_names, negative_names, obligations, owners


def verified_receipt(path: Path, evidence: Path, index: int, name: str, metadata: dict, kind: str) -> dict:
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"missing {kind} live receipt: {path}")
    row = json.loads(path.read_text())
    for field in ("candidate", "baseline_sha256", "config_sha256", "image_set_sha256"):
        if row.get(field) != metadata[field]:
            raise ValueError(f"{kind} {index:02d} has wrong {field}")
    if row.get("index") != index or row.get("name") != name:
        raise ValueError(f"{kind} {index:02d} name/order mismatch")
    if row.get("provider_result") != "PASS" or row.get("exit_code") != 0 or row.get("teardown") != "PASS":
        raise ValueError(f"{kind} {index:02d} did not complete a live provider control")
    for field in ("run_id", "attempt", "expected", "actual", "reason"):
        if not isinstance(row.get(field), str) or not row[field].strip():
            raise ValueError(f"{kind} {index:02d} lacks causal {field}")
    log = Path(row.get("log_path", ""))
    if (not log.is_absolute() or not log.is_relative_to(evidence.resolve()) or
            log.is_symlink() or not log.is_file() or not log.read_bytes()):
        raise ValueError(f"{kind} {index:02d} lacks live log")
    if digest(log) != row.get("log_sha256"):
        raise ValueError(f"{kind} {index:02d} log digest mismatch")
    classes, labels = set(), set()
    broker = metadata["images"]["broker"]["manifest_digest"]
    for control in json.loads(log.read_text()).get("controls", []):
        cited = Path(control["path"])
        if cited.is_symlink() or not cited.is_file() or digest(cited) != control.get("sha256"):
            raise ValueError(f"{kind} {index:02d} cites a control file that changed")
        drive = cited.relative_to(evidence / "drive").parts[0]
        result = json.loads(cited.read_text())
        if drive in IMAGE_CLASS_DRIVES:
            if not re.fullmatch(r"[0-9a-f]{64}", control.get("image_production_classes_sha256", "")):
                raise ValueError(f"{kind} {index:02d} lacks the executed shipped-image class digest")
            # The class tree was recomputed from the image that ran; that image must be the manifest's broker.
            if (control.get("broker_image_manifest_digest") != broker or
                    result.get("broker_image_manifest_digest") != broker or
                    result.get("image_production_classes_sha256") != control["image_production_classes_sha256"]):
                raise ValueError(f"{kind} {index:02d} ran an image that is not the manifest's broker image")
            classes.add(control["image_production_classes_sha256"])
        expected = control_labels(drive, result)
        if control.get("input_labels") != (expected or None):
            raise ValueError(f"{kind} {index:02d} hides its injected or task-local inputs")
        labels.update(expected)
    if (row.get("executed_image_classes_sha256") != (next(iter(classes)) if len(classes) == 1 else None) or
            row.get("broker_image_manifest_digest") != (broker if classes else None) or
            row.get("input_labels") != (sorted(labels) or None)):
        raise ValueError(f"{kind} {index:02d} class digest, image or input labels differ from its controls")
    if any(token in json.dumps(row).upper() for token in ("SIMULATED_PASS", "PARTIAL_PROBE", "FOCUSED_PASS")):
        raise ValueError(f"{kind} {index:02d} carries partial/simulated evidence")
    return row


def verified_pending(path: Path, evidence: Path, index: int, name: str, metadata: dict) -> dict:
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"missing provider {index:02d} pending receipt")
    row = json.loads(path.read_text())
    for field in ("candidate", "baseline_sha256", "config_sha256", "image_set_sha256"):
        if row.get(field) != metadata[field]:
            raise ValueError(f"provider {index:02d} pending {field} mismatch")
    producer, missing = PENDING_PRODUCER[index]
    if (row.get("index") != index or row.get("name") != name or
            row.get("provider_result") != "PENDING_PRODUCER" or row.get("state") != "PENDING_PRODUCER" or
            row.get("later_provider_owner") != producer or row.get("missing_authenticated_input") != missing or
            any(field in row for field in ("exit_code", "actual", "native_exit", "live_pass"))):
        raise ValueError(f"provider {index:02d} overclaims a live result")
    log = Path(row.get("log_path", ""))
    if (not log.is_absolute() or not log.is_relative_to(evidence.resolve()) or
            log.is_symlink() or not log.is_file() or digest(log) != row.get("log_sha256")):
        raise ValueError(f"provider {index:02d} pending log missing or changed")
    contract = Path(row.get("non_live_contract_path", ""))
    if (contract != evidence / "drive" / "temporal-contract.json" or contract.is_symlink() or
            not contract.is_file() or digest(contract) != row.get("non_live_contract_sha256")):
        raise ValueError(f"provider {index:02d} non-live contract binding mismatch")
    proof = json.loads(contract.read_text())
    if (row.get("executed_image_classes_sha256") != contract_classes(proof) or
            row.get("broker_image_manifest_digest") != contract_image(proof) or
            contract_image(proof) != metadata["images"]["broker"]["manifest_digest"] or
            row.get("input_labels") != CONTRACT_LABELS):
        raise ValueError(f"provider {index:02d} lacks the executed class digest, its manifest image or the injected-clock label")
    exit_path = evidence / "drive" / "temporal-contract.exit"
    if (proof.get("candidate") != metadata["candidate"] or
            proof.get("result") != "NON_LIVE_CONTRACT_ONLY" or proof.get("native_exit") != 0 or
            proof.get("teardown") != "PASS" or proof.get("controls", {}).get(f"{index:02d}") != "PASS" or
            exit_path.is_symlink() or not exit_path.is_file() or exit_path.read_text() != "0\n" or
            digest(exit_path) != row.get("non_live_contract_exit_sha256")):
        raise ValueError(f"provider {index:02d} lacks complete non-live capability proof")
    return row


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--evidence", required=True, type=Path)
    parser.add_argument("--candidate", required=True)
    args = parser.parse_args()
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    parent = subprocess.check_output(["git", "rev-parse", "HEAD^"], cwd=ROOT, text=True).strip()
    require_exact_parent(args.candidate, head, parent)
    if subprocess.check_output(["git", "status", "--porcelain", "--untracked-files=all"], cwd=ROOT):
        raise ValueError("candidate checkout is dirty")
    runtime, negative, obligations, owners = registry()
    meta_path = args.evidence / "manifest.json"
    metadata = json.loads(meta_path.read_text())
    if metadata.get("candidate") != head or metadata.get("baseline_sha256") != digest(BASELINE):
        raise ValueError("manifest has wrong candidate or canonical registry digest")
    require_superseded(metadata)
    for field in ("config_sha256", "image_set_sha256"):
        if not re.fullmatch(r"[0-9a-f]{64}", metadata.get(field, "")):
            raise ValueError(f"manifest lacks {field}")
    images = metadata.get("images")
    if not isinstance(images, dict) or set(images) != {"broker", "seal_init", "openbao", "spire", "edge"}:
        raise ValueError("manifest lacks exact five runtime images")
    for image in images.values():
        if not isinstance(image, dict) or not re.fullmatch(r"sha256:[0-9a-f]{64}", image.get("manifest_digest", "")):
            raise ValueError("runtime image manifest digest is missing")
        immutable = image.get("immutable_reference", "")
        if (not re.fullmatch(r"[A-Za-z0-9._/-]+@sha256:[0-9a-f]{64}", immutable) or
                immutable.rsplit("@", 1)[1] != image["manifest_digest"]):
            raise ValueError("runtime image has no exact immutable descriptor reference")
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", image.get("config_digest", "")) or not image.get("layer_digests"):
            raise ValueError("runtime image config/layer digests are missing")
        if any(not re.fullmatch(r"sha256:[0-9a-f]{64}", item) for item in image["layer_digests"]):
            raise ValueError("runtime image layer digest is invalid")
    canonical = lambda value: json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    if hashlib.sha256(canonical(images)).hexdigest() != metadata["image_set_sha256"]:
        raise ValueError("runtime image set digest does not match its exact image records")
    configs = metadata.get("config_files")
    if not isinstance(configs, dict) or not configs:
        raise ValueError("manifest lacks exact config files")
    for relative, recorded in configs.items():
        path = ROOT / relative
        if (relative != "infra/iam/compose.yaml" and
                not relative.startswith(("infra/key-management/", "infra/iam/spire/", "infra/iam/spire-keymanager/")) or
                path.is_symlink() or not path.is_file() or digest(path) != recorded):
            raise ValueError(f"config file missing or changed: {relative}")
    if hashlib.sha256(canonical(configs)).hexdigest() != metadata["config_sha256"]:
        raise ValueError("config set digest does not match exact source files")
    executed_classes: set[str] = set()
    for index, name in enumerate(runtime, 1):
        receipt = verified_receipt(args.evidence / "runtime" / f"{index:02d}.json", args.evidence,
                                   index, name, metadata, "runtime")
        if receipt.get("executed_image_classes_sha256"):
            executed_classes.add(receipt["executed_image_classes_sha256"])
    pending = []
    pending_producer = []
    for index, (name, obligation, owner_set) in enumerate(zip(negative, obligations, owners), 1):
        if index in PENDING_PRODUCER:
            row = verified_pending(args.evidence / "provider" / f"{index:02d}.json", args.evidence,
                                   index, name, metadata)
            if row.get("attempt") != obligation or set(row.get("later_owners", [])) != owner_set:
                raise ValueError(f"provider {index:02d} pending obligation/consumer owner mismatch")
            executed_classes.add(row["executed_image_classes_sha256"])
            pending_producer.append({"index": index, "name": name,
                                     "later_provider_owner": row["later_provider_owner"],
                                     "missing_authenticated_input": row["missing_authenticated_input"]})
            continue
        row = verified_receipt(args.evidence / "provider" / f"{index:02d}.json", args.evidence,
                               index, name, metadata, "provider")
        if row.get("executed_image_classes_sha256"):
            executed_classes.add(row["executed_image_classes_sha256"])
        if row.get("attempt") != obligation:
            raise ValueError(f"provider {index:02d} does not identify its reviewed causal attempt")
        if set(row.get("later_owners", [])) != owner_set:
            raise ValueError(f"provider {index:02d} later-owner allocation mismatch")
        expected_state = "PENDING_CONSUMER" if owner_set else "LIVE_PASS"
        if row.get("state") != expected_state:
            raise ValueError(f"provider {index:02d} overclaims or lacks consumer state")
        if owner_set and not row.get("missing_consumer_action"):
            raise ValueError(f"provider {index:02d} lacks consumer obligation")
        if owner_set:
            pending.append({"index": index, "name": name, "owners": sorted(owner_set),
                            "missing_action": row["missing_consumer_action"]})
    if len(executed_classes) > 1:
        raise ValueError("live drives executed different shipped-image class trees")
    result = {"candidate": head, "baseline_sha256": metadata["baseline_sha256"],
              "config_sha256": metadata["config_sha256"], "image_set_sha256": metadata["image_set_sha256"],
              "runtime_live_pass": len(runtime), "provider_live_pass": len(negative) - len(PENDING_PRODUCER),
              "provider_pending_producer": pending_producer, "pending_consumer": pending,
              "supersedes": metadata["supersedes"], "supersedes_locator": metadata["supersedes_locator"],
              "result": "PROVIDER_PARTIAL_PENDING_PRODUCER_AND_CONSUMER"}
    (args.evidence / "registry-result.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
