#!/usr/bin/env python3
"""Exercise pinned OpenBao PKCS#11 auto-unseal with a file:// tmpfs PIN."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import subprocess
import sys
import time
from image_classes import required_image

from docker_absent import absent


IMAGE = required_image("BGOW_OPENBAO_IMAGE")
# The token initializer subprocess (seal_initializer.py) needs this one: refuse up front, before any docker call.
required_image("BGOW_SEAL_INIT_IMAGE")
SOURCE_ROOT = Path(__file__).resolve().parent


def docker(*args: str, timeout: int = 45) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(["docker", *args], capture_output=True, timeout=timeout)


def checked(*args: str, timeout: int = 45) -> bytes:
    result = docker(*args, timeout=timeout)
    if result.returncode:
        raise RuntimeError(f"docker {args[0]} failed (exit {result.returncode})")
    return result.stdout


def wait_status(container: str, expect_success: bool) -> dict:
    deadline = time.monotonic() + 45
    while time.monotonic() < deadline:
        status = docker("exec", "-e", "BAO_ADDR=http://127.0.0.1:8200", container,
                        "bao", "status", "-format=json")
        if status.returncode in (0, 2):
            try:
                return json.loads(status.stdout)
            except json.JSONDecodeError:
                pass
        if checked("inspect", container, "--format", "{{.State.Running}}").strip() == b"false":
            break
        time.sleep(0.5)
    if expect_success:
        raise RuntimeError("OpenBao did not become ready")
    return {}


def start(name: str, token_volume: str, state: Path, config: Path, secret_dir: Path) -> None:
    checked(
        "run", "-d", "--name", name, "--network", "none", "--read-only", "--user", "1000:1000",
        "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", "128",
        "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,size=16777216,uid=1000,gid=1000",
        "--mount", f"type=volume,src={token_volume},dst=/opt/bgow/seal-tokens",
        "--mount", f"type=bind,src={state},dst=/bao/data",
        "--mount", f"type=bind,src={config},dst=/etc/openbao/openbao.hcl,readonly",
        "--mount", f"type=bind,src={secret_dir},dst=/run/secrets,readonly",
        "--mount", f"type=bind,src={SOURCE_ROOT / 'softhsm-openbao.conf'},dst=/opt/bgow/softhsm2.conf,readonly",
        "-e", "SOFTHSM2_CONF=/opt/bgow/softhsm2.conf", IMAGE,
    )


def assert_no_pin(container: str, pin: bytes) -> None:
    inspection = checked("inspect", container)
    logs = docker("logs", container).stdout + docker("logs", container).stderr
    process = docker("top", container, "-eo", "pid,args").stdout
    if any(pin in output for output in (inspection, logs, process)):
        raise RuntimeError("seal PIN escaped into inspect, logs or process arguments")
    env_rows = json.loads(inspection)[0]["Config"]["Env"]
    if any("PIN=" in row or "PIN_FILE=" in row for row in env_rows):
        raise RuntimeError("PIN-related environment variable exists")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--evidence", type=Path, required=True)
    args = parser.parse_args()
    run = "bgow151a2" + secrets.token_hex(4)
    token_volume = f"bgow-{run}-seal"
    name = f"{run}-openbao"
    root = Path("/dev/shm") / run
    secret_dir = root / "secrets"
    state = root / "data"
    config = root / "openbao.hcl"
    record: dict[str, object] = {"test": "seal-pin-file-live", "run_id": run}
    root.mkdir(mode=0o700)
    state.mkdir(mode=0o700)
    try:
        init = subprocess.run(
            [sys.executable, str(SOURCE_ROOT / "seal_initializer.py"), "--run-id", run,
             "--volume", token_volume, "--secret-dir", str(secret_dir)],
            capture_output=True, timeout=120,
        )
        if init.returncode:
            # The initializer emits only a constant error category, never a PIN.
            detail = init.stderr.decode("utf-8", "replace").strip()
            raise RuntimeError(f"seal initializer failed (exit {init.returncode}): {detail}")
        pin_path = secret_dir / "openbao-seal-pin"
        pin = pin_path.read_bytes()
        if len(pin) != 64 or stat.S_IMODE(pin_path.stat().st_mode) != 0o600:
            raise RuntimeError("seal PIN is not 256-bit hex in a 0600 file")
        if subprocess.check_output(["stat", "-f", "-c", "%T", pin_path], text=True).strip() != "tmpfs":
            raise RuntimeError("seal PIN is not on tmpfs")
        record["pin_file_mode"] = "0600"
        record["pin_file_fs"] = "tmpfs"
        probe = docker(
            "run", "--rm", "--network", "none", "--read-only", "--user", "1000:1000",
            "--mount", f"type=volume,src={token_volume},dst=/opt/bgow/seal-tokens",
            "--mount", f"type=bind,src={SOURCE_ROOT / 'softhsm-openbao.conf'},dst=/opt/bgow/softhsm2.conf,readonly",
            "-e", "SOFTHSM2_CONF=/opt/bgow/softhsm2.conf",
            "--entrypoint", "/usr/bin/softhsm2-util", IMAGE, "--show-slots",
        )
        if probe.returncode or f"{run}-openbao-seal".encode() not in probe.stdout:
            detail = (probe.stdout + probe.stderr)[-300:].decode("utf-8", "replace")
            raise RuntimeError(f"OpenBao image cannot enumerate the seal token (exit {probe.returncode}): {detail}")
        record["openbao_image_sees_seal_token"] = "PASS"
        config.write_text(
            'plugin_directory = "/opt/bgow/plugins"\n'
            'plugin "kms" "pkcs11" {\n  command = "openbao-plugin-kms-pkcs11"\n'
            '  sha256sum = "55245882727535579e710672f0eae1bcdddc846006db857baaa6e09e33d40faf"\n}\n'
            f'seal "pkcs11" {{\n  lib = "/usr/lib/softhsm/libsofthsm2.so"\n'
            f'  token_label = "{run}-openbao-seal"\n  pin = "file:///run/secrets/openbao-seal-pin"\n'
            '  key_label = "syn-openbao-seal"\n  mechanism = "0x1087"\n}\n'
            'storage "raft" {\n  path = "/bao/data"\n  node_id = "seal-pin-test"\n}\n'
            'listener "tcp" {\n  address = "127.0.0.1:8200"\n  tls_disable = 1\n}\n'
            'api_addr = "http://127.0.0.1:8200"\n'
            'cluster_addr = "https://127.0.0.1:8201"\n', encoding="utf-8",
        )
        config.chmod(0o600)
        start(name, token_volume, state, config, secret_dir)
        before = wait_status(name, True)
        if before.get("initialized") is not False or before.get("type") != "pkcs11":
            raise RuntimeError("OpenBao did not start with uninitialized PKCS#11 seal")
        init_result = docker("exec", "-e", "BAO_ADDR=http://127.0.0.1:8200", name,
                             "bao", "operator", "init", "-format=json", "-recovery-shares=1", "-recovery-threshold=1")
        if init_result.returncode:
            detail = init_result.stderr.decode("utf-8", "replace").strip()
            raise RuntimeError(f"OpenBao operator init failed (exit {init_result.returncode}): {detail}")
        # The root token and recovery keys stay only in this process memory.
        init_data = json.loads(init_result.stdout)
        if not init_data.get("root_token"):
            raise RuntimeError("OpenBao init returned no in-memory root token")
        del init_data, init_result
        after = wait_status(name, True)
        if after.get("initialized") is not True or after.get("sealed") is not False:
            raise RuntimeError("OpenBao failed to auto-unseal")
        assert_no_pin(name, pin)
        record["cold_start_auto_unseal"] = "PASS"
        record["pin_absent_from_process_env_args_logs"] = "PASS"
        checked("rm", "-f", name)
        start(name, token_volume, state, config, secret_dir)
        restarted = wait_status(name, True)
        if restarted.get("initialized") is not True or restarted.get("sealed") is not False:
            raise RuntimeError("same-run restart did not auto-unseal")
        assert_no_pin(name, pin)
        record["same_run_restart_auto_unseal"] = "PASS"
        checked("rm", "-f", name)
        pin_path.unlink()
        start(name, token_volume, state, config, secret_dir)
        missing = wait_status(name, False)
        if missing.get("sealed") is False:
            raise RuntimeError("missing seal PIN was accepted")
        record["missing_pin_refused"] = "PASS"
        record["result"] = "PASS"
    except Exception as failure:
        record["result"] = "FAIL"
        record["reason"] = str(failure)
        logs = docker("logs", name)
        raw = logs.stdout + logs.stderr
        if "pin" in locals() and pin in raw:
            record["log_contains_pin"] = True
        else:
            safe = re.sub(rb"[0-9a-fA-F]{64}", b"<hex-redacted>", raw)
            safe = re.sub(rb"hvs\.[A-Za-z0-9._-]+", b"<token-redacted>", safe)
            record["server_log_tail"] = safe[-1800:].decode("utf-8", "replace")
        raise
    finally:
        docker("rm", "-f", name)
        docker("volume", "rm", token_volume)
        shutil.rmtree(root, ignore_errors=True)
        surfaces = {
            "container_removed": absent(docker("inspect", name)),
            "seal_volume_removed": absent(docker("volume", "inspect", token_volume)),
            "private_state_removed": not root.exists(),
        }
        record["teardown"] = {"surfaces": surfaces, "result": "PASS" if all(surfaces.values()) else "FAIL"}
        if record["teardown"]["result"] != "PASS":
            record["result"] = "FAIL"
        args.evidence.parent.mkdir(parents=True, exist_ok=True)
        args.evidence.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        if record["teardown"]["result"] != "PASS":
            raise RuntimeError("seal PIN control teardown failed")


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print(f"seal PIN smoke: {error}", file=sys.stderr)
        raise SystemExit(1) from None
