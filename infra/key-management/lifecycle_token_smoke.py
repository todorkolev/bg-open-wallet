#!/usr/bin/env python3
"""Disposable live SoftHSM controls for the key lifetimes of record, ephemeral, AEAD-30 and MAC-30 keys.

One fresh token volume per mode; the Kotlin drive owns the clock seam, the restarts and the independent token
listing (see LiveLifecycleSmoke.kt). A mode passes only on its exact marker and a clean teardown.
"""

import argparse
import hashlib
import json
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

# mode -> (token domain, markers the drive must print)
MODES = {
    "record-15m": ("pid-transient", ("LIVE_LIFECYCLE_ROWS_RECORD_15M", "LIVE_LIFECYCLE_RECORD_15M")),
    "record-24h": ("notification-handoff", ("LIVE_LIFECYCLE_ROWS_RECORD_24H", "LIVE_LIFECYCLE_RECORD_24H")),
    "record-180d": ("evidence", ("LIVE_LIFECYCLE_ROWS_RECORD_180D", "LIVE_LIFECYCLE_RECORD_180D")),
    "ephemeral-15m": ("verifier-response", ("LIVE_LIFECYCLE_ROWS_EPHEMERAL_15M", "LIVE_LIFECYCLE_EPHEMERAL_15M")),
    "aead30": ("wallet-data", ("LIVE_LIFECYCLE_AEAD30",)),
    "aead30-crash": ("wallet-data", ("LIVE_LIFECYCLE_AEAD30_CRASH",)),
    "aead30-corrupt-retired": ("wallet-data", ("LIVE_LIFECYCLE_AEAD30_CORRUPT_RETIRED",)),
    "aead30-corrupt-current": ("wallet-data", ("LIVE_LIFECYCLE_AEAD30_CORRUPT_CURRENT",)),
    "mac30": ("pid-provider-abca", ("LIVE_LIFECYCLE_MAC30",)),
    "mac30-hardstop": ("pid-provider-abca", ("LIVE_LIFECYCLE_MAC30_HARDSTOP",)),
    "mac30-unreadable": ("pid-provider-abca", ("LIVE_LIFECYCLE_MAC30_UNREADABLE",)),
    "mac30-nonmac": ("supply-chain-tooling", ("LIVE_LIFECYCLE_MAC30_NONMAC",)),
}


def docker(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(["docker", *args], capture_output=True, text=True, timeout=300)
    if check and result.returncode:
        raise RuntimeError(f"docker {args[0]} exit {result.returncode}: {result.stderr[-300:]}")
    return result


def run_mode(mode: str, classes: Path, evidence: Path) -> dict[str, object]:
    domain, markers = MODES[mode]
    evidence.mkdir(parents=True, exist_ok=False)
    run_id = "b168l" + secrets.token_hex(5)
    volume = f"{run_id}-{mode}"
    private = Path("/dev/shm") / run_id
    pin_path = private / "token.pin"
    result: dict[str, object] = {"result": "FAILED", "mode": mode, "run_id": run_id, "teardown": "PENDING"}
    created_volume = False
    try:
        private.mkdir(mode=0o700)
        pin = "".join(secrets.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")
                      for _ in range(30)).encode("ascii")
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
            "--init-token", "--free", "--label", "bgow-probe-" + domain,
        ], pin, 4)
        for directory in ("main", "raw-java", "test"):
            if not (classes / directory).is_dir():
                raise RuntimeError(f"missing compiled classes: {directory}")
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
            "bg.openwallet.infra.keys.LiveLifecycleSmokeKt", mode, "/opt/bgow", check=False)
        (evidence / "native.stdout.log").write_text(process.stdout)
        (evidence / "native.stderr.log").write_text(process.stderr)
        (evidence / "native.exit").write_text(f"{process.returncode}\n")
        result["native_exit"] = process.returncode
        if process.returncode or any(marker + "=PASS" not in process.stdout.splitlines() for marker in markers):
            raise RuntimeError(f"live lifecycle mode {mode} did not print its exact markers")
        bind_image(result, BROKER_IMAGE, process.stdout)
        result["controls"] = list(markers)
        result["result"] = "PASS"
    except Exception as failure:
        result["error"] = str(failure)
    finally:
        if created_volume:
            result["volume_remove_exit"] = docker("volume", "rm", volume, check=False).returncode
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
    return result


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--classes", type=Path, required=True)
    parser.add_argument("--evidence", type=Path, required=True)
    parser.add_argument("--mode", choices=("all", *MODES), default="all")
    args = parser.parse_args()
    classes = args.classes.resolve(strict=True)
    evidence = args.evidence.resolve(strict=True)
    modes = tuple(MODES) if args.mode == "all" else (args.mode,)
    reports = {mode: run_mode(mode, classes, evidence / mode) for mode in modes}
    passed = all(report["result"] == "PASS" and report["teardown"] == "PASS" for report in reports.values())
    (evidence / "RESULT.json").write_text(json.dumps({
        "result": "PASS" if passed else "FAILED",
        "modes": {mode: {"result": r["result"], "teardown": r["teardown"], "run_id": r["run_id"]}
                  for mode, r in reports.items()},
    }, indent=2, sort_keys=True) + "\n")
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
