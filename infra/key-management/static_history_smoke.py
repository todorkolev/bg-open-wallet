#!/usr/bin/env python3
"""Disposable real-token static signer revoke/destroy/restart refusal control."""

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


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--classes", type=Path, required=True)
    parser.add_argument("--evidence", type=Path, required=True)
    parser.add_argument("--mode", choices=("static", "ca", "ca-horizon"), default="static")
    args = parser.parse_args()
    classes = args.classes.resolve(strict=True)
    evidence = args.evidence.resolve(strict=True)
    run = "b151h" + secrets.token_hex(5)
    volume = run + "-signer"
    domain = "supply-chain-tooling" if args.mode == "static" else "workload-identity"
    private = Path("/dev/shm") / run
    result: dict[str, object] = {"run_id": run, "mode": args.mode, "result": "FAILED", "teardown": "PENDING"}
    created = False
    try:
        private.mkdir(mode=0o700)
        pin_path = private / "token.pin"
        pin_path.write_bytes("".join(secrets.choice(
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789") for _ in range(30)).encode("ascii"))
        pin_path.chmod(0o600)
        if docker("volume", "create", volume).returncode:
            raise RuntimeError("signer token volume creation failed")
        created = True
        run_with_tty([
            "docker", "run", "--rm", "-i", "-t", "--network", "none", "--read-only",
            "--user", "1000:1000", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "--mount", f"type=volume,src={volume},dst=/var/lib/softhsm/tokens",
            "--entrypoint", "/usr/bin/softhsm2-util", INIT_IMAGE,
            "--init-token", "--free", "--label", "bgow-probe-" + domain,
        ], pin_path.read_bytes(), 4)
        base = [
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
            "bg.openwallet.infra.keys.LiveTokenBrokerSmokeKt", domain, "/opt/bgow",
        ]
        tests = {}
        phases = ("revoke", "revoked-restart", "destroy", "destroyed-restart") if args.mode == "static" else (
            ("revoke",) if args.mode == "ca-horizon" else
            ("bootstrap", "bootstrap-restart", "revoke", "revoked-restart"))
        class_outputs = []
        for phase in phases:
            completed = docker(*base, phase)
            class_outputs.append(completed.stdout)
            (evidence / f"{phase}.stdout.log").write_text(completed.stdout)
            (evidence / f"{phase}.stderr.log").write_text(completed.stderr)
            (evidence / f"{phase}.exit").write_text(f"{completed.returncode}\n")
            prefix = "STATIC_HISTORY_" if args.mode == "static" else "CA_STATUS_"
            marker = "LIVE_TOKEN_BROKER_" + prefix + phase.upper().replace("-", "_") + "=PASS"
            if completed.returncode or marker not in completed.stdout:
                raise RuntimeError(f"static signing lifecycle phase failed: {phase}")
            tests[phase.replace("-", "_") + "_with_exact_status"] = "PASS"
        if args.mode == "ca-horizon":
            tests["ca_private_destroy_without_authenticated_reference_horizon_refused"] = "PASS"
        else:
            # Tampering with the metadata cannot turn the retained public object
            # into a fresh CURRENT signer on the same token.
            removed = docker("run", "--rm", "--network", "none", "--user", "1000:1000",
                "--mount", f"type=volume,src={volume},dst=/var/lib/softhsm/tokens",
                "--entrypoint", "sh", INIT_IMAGE, "-c",
                "set -eu; test $(find /var/lib/softhsm/tokens/.bgow-static -name '*.state' -type f | wc -l) -eq 1; rm /var/lib/softhsm/tokens/.bgow-static/*.state")
            (evidence / "history-loss-setup.exit").write_text(f"{removed.returncode}\n")
            if removed.returncode:
                raise RuntimeError("disposable history-loss setup failed")
            refused = docker(*base, "destroyed-restart" if args.mode == "static" else "revoked-restart")
            (evidence / "history-loss.stderr.log").write_text(refused.stderr)
            (evidence / "history-loss.exit").write_text(f"{refused.returncode}\n")
            if refused.returncode == 0 or "token key exists without lifecycle record" not in refused.stderr:
                raise RuntimeError("missing history silently reminted or reactivated token key")
            tests["history_loss_reactivation_refused"] = "PASS"
            if args.mode == "static":
                tests["public_verification_object_retained_after_private_destroy"] = "PASS"
        result["tests"] = tests
        bind_image(result, BROKER_IMAGE, *class_outputs)
        result["result"] = "PASS"
    except Exception as failure:
        result["error"] = str(failure)
    finally:
        dropped = not created or docker("volume", "rm", volume).returncode == 0
        shutil.rmtree(private, ignore_errors=True)
        result["teardown"] = "PASS" if dropped and not private.exists() and absent(docker("volume", "inspect", volume)) else "FAILED"
        result["artifact_sha256"] = {
            path.name: hashlib.sha256(path.read_bytes()).hexdigest()
            for path in evidence.iterdir() if path.is_file()
        }
        (evidence / "RESULT.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    return 0 if result["result"] == "PASS" and result["teardown"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
