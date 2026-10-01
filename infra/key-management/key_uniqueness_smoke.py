#!/usr/bin/env python3
"""Compare real token-generated signer public keys across purposes and fresh runs."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys

from docker_absent import absent
from image_classes import CLASS_LOG_FLAG, CLASS_PATH, bind_image, required_image

from seal_initializer import run_with_tty


BROKER_IMAGE = required_image("BGOW_BROKER_IMAGE")
INIT_IMAGE = required_image("BGOW_SEAL_INIT_IMAGE")
LABEL = "bgow-probe-wallet-provider"


def docker(*arguments: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["docker", *arguments], capture_output=True, text=True, timeout=120)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--classes", type=Path, required=True)
    parser.add_argument("--evidence", type=Path, required=True)
    args = parser.parse_args()
    classes = args.classes.resolve(strict=True)
    evidence = args.evidence.resolve(strict=True)
    run = "b151u" + secrets.token_hex(5)
    private = Path("/dev/shm") / run
    volumes: list[str] = []
    result: dict[str, object] = {"run_id": run, "result": "FAILED", "teardown": "PENDING"}
    try:
        private.mkdir(mode=0o700)
        absent_module = private / "not-a-pkcs11-module"
        absent_module.write_bytes(b"deliberately absent pinned PKCS11 module\n")
        absent_module.chmod(0o600)
        original_catalogue = json.loads((Path(__file__).resolve().parent / "catalogue.json").read_text())
        invalid = []
        for field, value in (("key_class", "unknown_class"), ("service_owner", "UNKNOWN-OWNER")):
            altered = json.loads(json.dumps(original_catalogue))
            altered["key_catalog"][0][field] = value
            path = private / f"invalid-{field}.json"
            path.write_text(json.dumps(altered, sort_keys=True) + "\n")
            path.chmod(0o600)
            invalid.append(path)
        observed: list[dict[str, str]] = []
        class_outputs: list[str] = []
        for index in (1, 2):
            volume = f"{run}-wallet-provider-{index}"
            pin_path = private / f"token-{index}.pin"
            pin = "".join(secrets.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")
                          for _ in range(30)).encode("ascii")
            with pin_path.open("xb") as output:
                output.write(pin)
            pin_path.chmod(0o600)
            created = docker("volume", "create", volume)
            if created.returncode:
                raise RuntimeError("token volume creation failed")
            volumes.append(volume)
            run_with_tty([
                "docker", "run", "--rm", "-i", "-t", "--network", "none", "--read-only",
                "--user", "1000:1000", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                "--mount", f"type=volume,src={volume},dst=/var/lib/softhsm/tokens",
                "--entrypoint", "/usr/bin/softhsm2-util", INIT_IMAGE,
                "--init-token", "--free", "--label", LABEL,
            ], pin, 4)
            command = [
                "run", "--rm", "--network", "none", "--read-only", "--user", "1000:1000",
                "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", "64",
                "--mount", f"type=volume,src={volume},dst=/var/lib/softhsm/tokens",
                "--mount", f"type=bind,src={pin_path},dst=/tmp/token.pin,readonly",
                "--mount", f"type=bind,src={classes / 'main'},dst=/opt/probe/main,readonly",
                "--mount", f"type=bind,src={classes / 'raw-java'},dst=/opt/probe/raw,readonly",
                "--mount", f"type=bind,src={classes / 'test'},dst=/opt/probe/test,readonly",
                "--mount", f"type=bind,src={invalid[0]},dst=/opt/probe/invalid-class.json,readonly",
                "--mount", f"type=bind,src={invalid[1]},dst=/opt/probe/invalid-owner.json,readonly",
                "--entrypoint", "java", BROKER_IMAGE,
                "--add-modules=jdk.crypto.cryptoki",
                "--add-exports=jdk.crypto.cryptoki/sun.security.pkcs11.wrapper=ALL-UNNAMED",
                CLASS_LOG_FLAG, "-cp", CLASS_PATH,
                "bg.openwallet.infra.keys.LiveTokenBrokerSmokeKt", "wallet-provider", "/opt/bgow",
                "/opt/probe/invalid-class.json", "/opt/probe/invalid-owner.json",
            ]
            process = docker(*command)
            (evidence / f"run-{index}.stdout.log").write_text(process.stdout)
            (evidence / f"run-{index}.stderr.log").write_text(process.stderr)
            (evidence / f"run-{index}.exit").write_text(f"{process.returncode}\n")
            if (process.returncode or "LIVE_TOKEN_BROKER_WALLET_PROVIDER_UNIQUENESS=PASS" not in process.stdout or
                    "LIVE_TOKEN_BROKER_UNKNOWN_CLASS_OWNER_DOMAIN_REFUSED=PASS" not in process.stdout):
                raise RuntimeError(f"token key generation failed in fresh run {index}")
            matches = dict(re.findall(r"^SPKI_(WIA|KA)_SHA256=([0-9a-f]{64})$", process.stdout, re.M))
            if set(matches) != {"WIA", "KA"} or matches["WIA"] == matches["KA"]:
                raise RuntimeError("purpose-separated public key inventory was duplicated")
            observed.append(matches)
            class_outputs.append(process.stdout)
            if index == 1:
                masked = command.copy()
                masked[masked.index("--entrypoint"):masked.index("--entrypoint")] = [
                    "--mount", f"type=bind,src={absent_module},dst=/usr/lib/softhsm/libsofthsm2.so,readonly",
                ]
                denied = docker(*masked)
                (evidence / "provider-absent.stderr.log").write_text(denied.stderr)
                (evidence / "provider-absent.exit").write_text(f"{denied.returncode}\n")
                if denied.returncode == 0 or "SoftHSM2 module digest mismatch" not in denied.stderr:
                    raise RuntimeError("missing pinned provider did not fail for its exact digest reason")
                restored = docker(*command)
                (evidence / "provider-restored.stdout.log").write_text(restored.stdout)
                (evidence / "provider-restored.stderr.log").write_text(restored.stderr)
                (evidence / "provider-restored.exit").write_text(f"{restored.returncode}\n")
                if restored.returncode or "LIVE_TOKEN_BROKER_WALLET_PROVIDER_UNIQUENESS=PASS" not in restored.stdout:
                    raise RuntimeError("restored exact provider did not recover the same token")
                again = dict(re.findall(r"^SPKI_(WIA|KA)_SHA256=([0-9a-f]{64})$", restored.stdout, re.M))
                if again != matches:
                    raise RuntimeError("restored provider silently replaced token key material")
        if any(observed[0][purpose] == observed[1][purpose] for purpose in ("WIA", "KA")):
            raise RuntimeError("a fresh token reproduced previous run public key material")
        result["public_spki_sha256"] = observed
        bind_image(result, BROKER_IMAGE, *class_outputs)
        result["tests"] = {
            "unknown_class_owner_domain_refused": "PASS",
            "distinct_wia_ka_token_keys_per_purpose": "PASS",
            "fresh_run_reseed_changes_both_token_keys": "PASS",
            "missing_provider_refused_without_fallback_and_same_token_restored": "PASS",
        }
        result["result"] = "PASS"
    except Exception as failure:
        result["error"] = str(failure)
    finally:
        removed = {volume: docker("volume", "rm", volume).returncode == 0 for volume in volumes}
        shutil.rmtree(private, ignore_errors=True)
        result["teardown"] = "PASS" if all(removed.values()) and not private.exists() and all(
            absent(docker("volume", "inspect", volume)) for volume in volumes) else "FAILED"
        result["artifact_sha256"] = {
            path.name: hashlib.sha256(path.read_bytes()).hexdigest()
            for path in evidence.glob("run-*.*") if path.is_file()
        }
        (evidence / "RESULT.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    return 0 if result["result"] == "PASS" and result["teardown"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
