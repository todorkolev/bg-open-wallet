#!/usr/bin/env python3
"""Disposable token-backed temporal contract control, never live producer proof."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys

from docker_absent import absent
from image_classes import CLASS_LOG_FLAG, CLASS_PATH, bind_image, required_image

from seal_initializer import run_with_tty


BROKER_IMAGE = required_image("BGOW_BROKER_IMAGE")
INIT_IMAGE = required_image("BGOW_SEAL_INIT_IMAGE")


def docker(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["docker", *args], capture_output=True, text=True, timeout=120)


PREFIX = "NON_LIVE_CONTRACT_ONLY_"
MODE_MARKERS = {
    "trust-bootstrap": (
        "BOOTSTRAP_REAL_TOKEN_ONE_USE_RETIRE", "BOOTSTRAP_NORMAL_SPIFFE_MTLS",
        "BOOTSTRAP_RESTART_PRIVATE_ABSENT"),
    "trust": (
        "TRUST_NEXT_PREPUBLISHED_CURRENT_ONLY_SIGN",
        "ROW_05_REFERENCE_MAX_EXPIRY_RETAINED_FORGED_REFUSED",
        "ROW_05_SHORTER_REFERENCE_AFTER_LONGER_KEEPS_MAX_EXPIRY",
        "TRUST_RESTART_KEEPS_STATE_DROPS_TIME_SEED",
        "ROW_20_EXACT_24H_CUTOVER_ZERO_OVERLAP",
        "ROW_05_REMOVAL_ALLOWED_ONLY_AFTER_MAX_REFERENCED_EXPIRY",
        "ROW_20_RESTART_SUCCESSOR_ONLY",
        "ROW_06_ORDINARY_REFERENCE_AFTER_RELEASE_KEEPS_INDEFINITE_HISTORY",
        "ROW_06_RELEASE_HISTORY_INDEFINITE_ACROSS_RESTART",
        "ROW_08_NEXT_PREPUBLICATION_CURRENT_ONLY"),
    "wia-status": (
        "ROW_18_EXPIRED_KEY_REFUSED", "ROW_28_EXACT_TIME_ONE_SHOT_FINAL_PURPOSE_VERSION_IDENTITY",
        "ROW_29_DURABLE_FINAL_SEAL_ACROSS_RESTART"),
    "ka-status": ("ROW_18_REVOKED_DESTROYED_REFUSED_ACROSS_RESTART",),
    # AC3 positive capability with the real token key as the only private signer (no software signer).
    "trusted-time": (
        "GENESIS_TRUSTED_TIME_REAL_TOKEN_SIGNED_ONE_USE_AUTHENTICATED",
        "GENESIS_TRUSTED_TIME_EXACT_24H_SHORT_LONG_ISSUED_PREVIOUS_REFUSED_UNBURNED",
        "GENESIS_TRUSTED_TIME_BOOTSTRAP_MUST_LIST_THE_DOMAINS_OWN_KEY",
        "GENESIS_TRUSTED_TIME_DIGEST_BOUND_BY_BOOTSTRAP_ONLY_IF_REAL",
        "GENESIS_TRUSTED_TIME_REAL_KEY_ORDINARY_CURRENT_SIGN",
        "GENESIS_TRUSTED_TIME_REAL_SIGNER_CHAINS_ITS_OWN_ANCHORS",
        "GENESIS_TRUSTED_TIME_OP27_UNAUTHORISED_AND_OVERSIZE_REFUSED_BEFORE_BUFFERING",
        "GENESIS_TRUSTED_TIME_HOSTILE_FIELDS_AND_NESTING_DO_NOT_STOP_THE_BROKER",
        "GENESIS_TRUSTED_TIME_COMPLETE_MULTI_PAGE_RESTART_CHAIN_OVER_120_ACCEPTED_AND_BOUNDED",
        "GENESIS_TRUSTED_TIME_RESTART_CATCH_UP_CHAIN_INTERMEDIATE_TIME_DEFERRED",
        "GENESIS_TRUSTED_TIME_EXPIRED_LAST_LINK_REFUSED_EXPIRED_INTERMEDIATES_ACCEPTED",
        "GENESIS_TRUSTED_TIME_FINAL_ANCHOR_ONLY_EXACT_REAL_TOKEN_SIGNED_THEN_SEALED"),
    "rp-registry": (
        "GENESIS_RP_REGISTRY_REAL_TOKEN_SIGNED_ONE_USE_AUTHENTICATED",
        "GENESIS_RP_REGISTRY_EXACT_24H_SHORT_LONG_ISSUED_PREVIOUS_REFUSED_UNBURNED",
        "GENESIS_RP_REGISTRY_DIGEST_BOUND_BY_BOOTSTRAP_ONLY_IF_REAL",
        "GENESIS_RP_REGISTRY_REAL_KEY_ORDINARY_CURRENT_SIGN"),
    "pid-status": (
        "GENESIS_PID_STATUS_REAL_TOKEN_SIGNED_ONE_USE_AUTHENTICATED",
        "GENESIS_PID_STATUS_EXACT_24H_SHORT_LONG_ISSUED_PREVIOUS_REFUSED_UNBURNED",
        "GENESIS_PID_STATUS_DIGEST_BOUND_BY_BOOTSTRAP_ONLY_IF_REAL",
        "GENESIS_PID_STATUS_REAL_KEY_ORDINARY_CURRENT_SIGN"),
    # BGOW-001.169 op 29 over the real status-trust broker and token (the four cross-domain leaf keys are controlled).
    "run-certificates": (
        "RUN_CERTIFICATES_MANAGER_ONLY_PRE_RUN_DOOR", "RUN_CERTIFICATES_PLAN_DOMAIN_AND_ISSUER_FIXED",
        "RUN_CERTIFICATES_TYPED_INTENT_ONE_ELEMENT_MUTATIONS_REFUSED_UNCHANGED",
        "RUN_CERTIFICATES_CROSS_DOMAIN_SUBJECT_KEY_RULES", "RUN_CERTIFICATES_REAL_TOKEN_ISSUED_VERIFIED_ONCE",
        "RUN_CERTIFICATES_SPKI_AND_SERIAL_UNIQUE", "RUN_CERTIFICATES_RESTART_KEEPS_BURNS_AND_ISSUES_REST",
        "RUN_CERTIFICATES_GENERATED_AT_IS_THE_LAST_SECOND",
        "RUN_CERTIFICATES_CRASH_INTERRUPTED_BURN_NEVER_RESIGNED_AND_FAILS_OP17_CLOSED",
        "RUN_CERTIFICATES_OLD_SCHEMA_FAILS_CLOSED_UNTOUCHED", "RUN_CERTIFICATES_OP17_ISOLATED_PAIRS_REFUSED_UNCHANGED",
        "RUN_CERTIFICATES_OP17_ACCEPTS_EXACT_ISSUANCE_THEN_DOOR_CLOSED",
        "RUN_CERTIFICATES_ORDINARY_CA_SIGNING_CLOSED_BEFORE_ANCHOR"),
    # The same-domain half over the real wallet-provider broker and token: its root and both leaves are its own keys.
    "run-certs-wallet": (
        "RUN_CERTS_WALLET_SAME_DOMAIN_SUBJECT_KEY_RULES", "RUN_CERTS_WALLET_SAME_DOMAIN_ISSUED_VERIFIED",
        "RUN_CERTS_WALLET_OP17_ISOLATED_PAIRS_REFUSED_UNCHANGED", "RUN_CERTS_WALLET_OP17_ACCEPTS_EXACT_ISSUANCE"),
}
# Each pending-producer row needs its positive, causal refusal and restart control in the named modes.
ROW_MARKERS = {
    "05": (("trust", "ROW_05_REFERENCE_MAX_EXPIRY_RETAINED_FORGED_REFUSED"),
           ("trust", "ROW_05_SHORTER_REFERENCE_AFTER_LONGER_KEEPS_MAX_EXPIRY"),
           ("trust", "ROW_05_REMOVAL_ALLOWED_ONLY_AFTER_MAX_REFERENCED_EXPIRY"),
           ("trust", "TRUST_RESTART_KEEPS_STATE_DROPS_TIME_SEED")),
    "06": (("trust", "ROW_06_ORDINARY_REFERENCE_AFTER_RELEASE_KEEPS_INDEFINITE_HISTORY"),
           ("trust", "ROW_06_RELEASE_HISTORY_INDEFINITE_ACROSS_RESTART")),
    "08": (("trust", "TRUST_NEXT_PREPUBLISHED_CURRENT_ONLY_SIGN"), ("trust", "ROW_08_NEXT_PREPUBLICATION_CURRENT_ONLY")),
    "18": (("wia-status", "ROW_18_EXPIRED_KEY_REFUSED"), ("ka-status", "ROW_18_REVOKED_DESTROYED_REFUSED_ACROSS_RESTART")),
    "20": (("trust", "ROW_20_EXACT_24H_CUTOVER_ZERO_OVERLAP"), ("trust", "ROW_20_RESTART_SUCCESSOR_ONLY")),
    "28": (("wia-status", "ROW_28_EXACT_TIME_ONE_SHOT_FINAL_PURPOSE_VERSION_IDENTITY"),),
    "29": (("wia-status", "ROW_29_DURABLE_FINAL_SEAL_ACROSS_RESTART"),),
}


def run_mode(mode: str, classes: Path, evidence: Path) -> dict[str, object]:
    evidence.mkdir(parents=True, exist_ok=False)
    run = "b151t" + secrets.token_hex(5)
    volume = run + "-" + mode
    private = Path("/dev/shm") / run
    pin_path = private / "token.pin"
    report: dict[str, object] = {"result": "FAILED", "teardown": "PENDING",
                                 "run_id": run, "kind": "NON_LIVE_CONTRACT_ONLY", "mode": mode}
    created = False
    try:
        private.mkdir(mode=0o700)
        pin_path.write_bytes("".join(secrets.choice(
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789") for _ in range(30)).encode("ascii"))
        pin_path.chmod(0o600)
        for label, image in (("broker", BROKER_IMAGE), ("seal_init", INIT_IMAGE)):
            inspected = docker("image", "inspect", "--format", "{{.Id}}", image)
            if inspected.returncode:
                raise RuntimeError(f"missing pinned {label} image")
            report[label + "_image_id"] = inspected.stdout.strip()
        created = docker("volume", "create", volume).returncode == 0
        if not created:
            raise RuntimeError("token volume creation failed")
        run_with_tty([
            "docker", "run", "--rm", "-i", "-t", "--network", "none", "--read-only",
            "--user", "1000:1000", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "--mount", f"type=volume,src={volume},dst=/var/lib/softhsm/tokens",
            "--entrypoint", "/usr/bin/softhsm2-util", INIT_IMAGE,
            "--init-token", "--free", "--label", "bgow-probe-" + mode,
        ], pin_path.read_bytes(), 4)
        process = docker(
            "run", "--rm", "--network", "none", "--read-only", "--user", "1000:1000",
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", "64",
            "--mount", f"type=volume,src={volume},dst=/var/lib/softhsm/tokens",
            "--mount", f"type=bind,src={pin_path},dst=/tmp/token.pin,readonly",
            "--mount", f"type=bind,src={classes / 'main'},dst=/opt/probe/main,readonly",
            "--mount", f"type=bind,src={classes / 'raw-java'},dst=/opt/probe/raw,readonly",
            "--mount", f"type=bind,src={classes / 'test'},dst=/opt/probe/test,readonly",
            "--entrypoint", "java", BROKER_IMAGE,
            "--add-modules=jdk.crypto.cryptoki",
            "--add-exports=jdk.crypto.cryptoki/sun.security.pkcs11.wrapper=ALL-UNNAMED",
            CLASS_LOG_FLAG, "-cp", CLASS_PATH,
            "bg.openwallet.infra.keys.LiveTemporalContractSmokeKt", mode, "/opt/bgow")
        (evidence / "native.stdout.log").write_text(process.stdout)
        (evidence / "native.stderr.log").write_text(process.stderr)
        (evidence / "native.exit").write_text(f"{process.returncode}\n")
        report["native_exit"] = process.returncode
        expected = tuple(PREFIX + marker + "=PASS" for marker in MODE_MARKERS[mode])
        if process.returncode or any(marker not in process.stdout for marker in expected):
            raise RuntimeError("token-backed temporal contract did not complete")
        report["controls"] = list(expected)
        bind_image(report, BROKER_IMAGE, process.stdout)
        report["result"] = "NON_LIVE_CONTRACT_ONLY"
    except Exception as error:
        report["error"] = str(error)
    finally:
        removed = not created or docker("volume", "rm", volume).returncode == 0
        shutil.rmtree(private, ignore_errors=True)
        gone = absent(docker("volume", "inspect", volume))
        report["teardown"] = "PASS" if removed and gone and not private.exists() else "FAILED"
        report["artifact_sha256"] = {
            item.name: hashlib.sha256(item.read_bytes()).hexdigest()
            for item in evidence.iterdir() if item.is_file()
        }
        (evidence / "RESULT.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    return report


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--classes", type=Path, required=True)
    parser.add_argument("--evidence", type=Path, required=True)
    parser.add_argument("--mode", choices=(*MODE_MARKERS, "all"), default="all")
    parser.add_argument("--candidate", help="exact candidate SHA bound into the aggregate result")
    parser.add_argument("--result", type=Path, help="aggregate seven-control result (mode all only)")
    args = parser.parse_args()
    classes = args.classes.resolve(strict=True)
    evidence = args.evidence.resolve(strict=True)
    for name in ("main", "raw-java", "test"):
        if not (classes / name).is_dir():
            raise SystemExit(f"missing compiled classes: {name}")
    modes = tuple(MODE_MARKERS) if args.mode == "all" else (args.mode,)
    reports = {mode: run_mode(mode, classes, evidence / mode) for mode in modes}
    ok = all(r["result"] == "NON_LIVE_CONTRACT_ONLY" and r["teardown"] == "PASS" for r in reports.values())
    if args.mode != "all":
        return 0 if ok else 1
    if not args.candidate or not args.result:
        raise SystemExit("--candidate and --result are required for the aggregate")
    stdout = {mode: (evidence / mode / "native.stdout.log").read_text() for mode in modes}
    controls = {row: "PASS" if ok and all(PREFIX + marker + "=PASS" in stdout[mode] for mode, marker in needs)
                else "FAILED" for row, needs in sorted(ROW_MARKERS.items())}
    aggregate = {
        "candidate": args.candidate, "kind": "NON_LIVE_CONTRACT_ONLY", "result": "NON_LIVE_CONTRACT_ONLY",
        "native_exit": 0 if ok else 1, "teardown": "PASS" if ok else "FAILED", "controls": controls,
        "modes": {mode: {"run_id": r["run_id"], "native_exit": r.get("native_exit"), "teardown": r["teardown"],
                         "broker_image_id": r.get("broker_image_id"),
                         "image_production_classes_sha256": r.get("image_production_classes_sha256"),
                         "broker_image_manifest_digest": r.get("broker_image_manifest_digest"),
                         "result_sha256": hashlib.sha256((evidence / mode / "RESULT.json").read_bytes()).hexdigest()}
                  for mode, r in reports.items()},
        "input_labels": "controlled fixture anchors/JWS/references and an injected test clock (INJECTED_TEST_CLOCK) on the "
                        "real broker classes; never a live provider or producer result",
    }
    with args.result.open("x") as handle:
        handle.write(json.dumps(aggregate, indent=2, sort_keys=True) + "\n")
    return 0 if ok and set(controls.values()) == {"PASS"} else 1


if __name__ == "__main__":
    sys.exit(main())
