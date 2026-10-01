#!/usr/bin/env python3
"""One disposable live SoftHSM control for the AEAD-30 broker path."""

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


def docker(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(["docker", *args], capture_output=True, text=True, timeout=120)
    if check and result.returncode:
        raise RuntimeError(f"docker {args[0]} exit {result.returncode}: {result.stderr[-300:]}")
    return result


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--classes", type=Path, required=True)
    parser.add_argument("--evidence", type=Path, required=True)
    parser.add_argument("--restart", action="store_true")
    args = parser.parse_args()
    classes = args.classes.resolve(strict=True)
    evidence = args.evidence.resolve(strict=True)
    run_id = "b151e" + secrets.token_hex(5)
    volume = run_id + "-wallet-data"
    private = Path("/dev/shm") / run_id
    pin_path = private / "token.pin"
    probe_dir = private / "probe"
    result: dict[str, object] = {"result": "FAILED", "run_id": run_id, "controls": [], "teardown": "PENDING"}
    created_volume = False
    try:
        private.mkdir(mode=0o700)
        overlap_fixtures: list[Path] = []
        if not args.restart:
            original = json.loads((Path(__file__).resolve().parent / "catalogue.json").read_text())
            for label in ("ambiguous", "excess"):
                altered = json.loads(json.dumps(original))
                row = next(item for item in altered["symmetric_and_ephemeral_catalog"]
                           if item["key_id_pattern"] == "syn-data-wallet-provider")
                if label == "ambiguous":
                    row["decrypt_overlap_minutes"] = 15
                else:
                    row["decrypt_overlap_hours"] = 25
                fixture = private / f"{label}-overlap.json"
                fixture.write_text(json.dumps(altered, sort_keys=True) + "\n")
                fixture.chmod(0o600)
                overlap_fixtures.append(fixture)
        if args.restart:
            probe_dir.mkdir(mode=0o700)
        pin = "".join(secrets.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789") for _ in range(30)).encode("ascii")
        with pin_path.open("xb") as output:
            output.write(pin)
        pin_path.chmod(0o600)
        docker("volume", "create", volume)
        created_volume = True
        run_with_tty([
            "docker", "run", "--rm", "-i", "-t", "--network", "none", "--read-only",
            "--user", "1000:1000", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "--mount", f"type=volume,src={volume},dst=/var/lib/softhsm/tokens",
            "--entrypoint", "/usr/bin/softhsm2-util", INIT_IMAGE,
            "--init-token", "--free", "--label", "bgow-probe-wallet-data",
        ], pin, 4)
        main_classes = classes / "main"
        raw_classes = classes / "raw-java"
        test_classes = classes / "test"
        for directory in (main_classes, raw_classes, test_classes):
            if not directory.is_dir():
                raise RuntimeError(f"missing compiled classes: {directory.name}")
        command = [
            "run", "--rm", "--network", "none", "--read-only", "--user", "1000:1000",
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", "64",
            "--mount", f"type=volume,src={volume},dst=/var/lib/softhsm/tokens",
            "--mount", f"type=bind,src={pin_path},dst=/tmp/token.pin,readonly",
            "--mount", f"type=bind,src={main_classes},dst=/opt/probe/main,readonly",
            "--mount", f"type=bind,src={raw_classes},dst=/opt/probe/raw,readonly",
            "--mount", f"type=bind,src={test_classes},dst=/opt/probe/test,readonly",
            *(["--mount", f"type=bind,src={probe_dir},dst=/run/probe"] if args.restart else []),
            *(["--mount", f"type=bind,src={overlap_fixtures[0]},dst=/opt/probe/ambiguous-overlap.json,readonly",
               "--mount", f"type=bind,src={overlap_fixtures[1]},dst=/opt/probe/excess-overlap.json,readonly"]
              if not args.restart else []),
            "--entrypoint", "java", BROKER_IMAGE,
            "--add-modules=jdk.crypto.cryptoki",
            "--add-exports=jdk.crypto.cryptoki/sun.security.pkcs11.wrapper=ALL-UNNAMED",
            CLASS_LOG_FLAG, "-cp", CLASS_PATH,
        ]
        if args.restart:
            phases = (
                ("seed", "LIVE_ENVELOPE_RESTART_SEED=PASS"),
                ("resume", "LIVE_ENVELOPE_RESTART_RECOVER_OVERLAP_NONCE_ERASURE=PASS"),
            )
            output = []
            errors = []
            for phase, expected in phases:
                process = docker(*command, "bg.openwallet.infra.keys.EnvelopeRestartSmokeKt",
                                 "wallet-data", "/opt/bgow", phase, check=False)
                output.append(process.stdout)
                errors.append(process.stderr)
                result[f"{phase}_exit"] = process.returncode
                (evidence / "native.stdout.log").write_text("".join(output))
                (evidence / "native.stderr.log").write_text("".join(errors))
                (evidence / "native.exit").write_text(f"{process.returncode}\n")
                if process.returncode or expected not in process.stdout:
                    raise RuntimeError(f"live envelope {phase} phase failed")
            result["native_exit"] = 0
            bind_image(result, BROKER_IMAGE, *output)
        else:
            process = docker(*command, "bg.openwallet.infra.keys.LiveTokenBrokerSmokeKt",
                             "wallet-data", "/opt/bgow", "/opt/probe/ambiguous-overlap.json",
                             "/opt/probe/excess-overlap.json", check=False)
            (evidence / "native.stdout.log").write_text(process.stdout)
            (evidence / "native.stderr.log").write_text(process.stderr)
            (evidence / "native.exit").write_text(f"{process.returncode}\n")
            result["native_exit"] = process.returncode
            if (process.returncode or "LIVE_TOKEN_BROKER_AEAD30_ROTATION_NONCE_OVERLAP=PASS" not in process.stdout or
                    "LIVE_TOKEN_BROKER_INVALID_OVERLAP_POLICY_REFUSED=PASS" not in process.stdout):
                raise RuntimeError("live token broker omitted AEAD-30 control marker")
            bind_image(result, BROKER_IMAGE, process.stdout)
        result["controls"] = [
            "token AEAD-30 opaque encrypt/decrypt", "same-version nonce reuse refusal",
            "distinct maker/checker refusal", "early rotation refusal", "rotation-required refusal",
            "approved rotation", "old-version bounded decrypt", "overlap-expiry refusal",
            "successor decrypt", "revoke refusal", "token destroy",
        ]
        if not args.restart:
            result["controls"] += ["ambiguous decrypt overlap startup refusal",
                                   "excess decrypt overlap startup refusal"]
        result["result"] = "PASS"
    except Exception as failure:
        result["error"] = str(failure)
    finally:
        if created_volume:
            removal = docker("volume", "rm", volume, check=False)
            result["volume_remove_exit"] = removal.returncode
        if private.exists():
            shutil.rmtree(private)
        volume_gone = absent(docker("volume", "inspect", volume, check=False))
        result["teardown"] = "PASS" if volume_gone and not private.exists() else "FAILED"
        for name in ("native.stdout.log", "native.stderr.log", "native.exit"):
            path = evidence / name
            if path.is_file():
                data = path.read_bytes()
                if b"token.pin" not in data and b"PIN=" not in data:
                    result.setdefault("artifact_sha256", {})[name] = hashlib.sha256(data).hexdigest()
        (evidence / "RESULT.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    return 0 if result["result"] == "PASS" and result["teardown"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
