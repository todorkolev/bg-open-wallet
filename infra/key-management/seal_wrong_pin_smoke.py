#!/usr/bin/env python3
"""Prove wrong or lost seal PIN requires a fresh run, never token recovery."""

import argparse
import json
import os
from pathlib import Path
import secrets
import shutil
import stat
import subprocess
import sys

from docker_absent import absent

from seal_pin_smoke import assert_no_pin, docker, start, wait_status


SOURCE_ROOT = Path(__file__).resolve().parent


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--evidence", type=Path, required=True)
    args = parser.parse_args()
    run = "b151w" + secrets.token_hex(4)
    root = Path("/dev/shm") / run
    secret_dir = root / "secrets"
    state = root / "data"
    config = root / "openbao.hcl"
    volume = f"bgow-{run}-seal"
    container = f"{run}-openbao"
    rebuilt_run = "b151r" + secrets.token_hex(4)
    rebuilt_root = Path("/dev/shm") / rebuilt_run
    rebuilt_secrets = rebuilt_root / "secrets"
    rebuilt_state = rebuilt_root / "data"
    rebuilt_config = rebuilt_root / "openbao.hcl"
    rebuilt_volume = f"bgow-{rebuilt_run}-seal"
    rebuilt_container = f"{rebuilt_run}-openbao"
    report: dict[str, object] = {"run_id": run, "rebuild_run_id": rebuilt_run,
                                 "test": "wrong-and-lost-seal-pin-whole-run-rebuild", "result": "FAIL"}
    root.mkdir(mode=0o700)
    state.mkdir(mode=0o700)
    try:
        command = [
            sys.executable, str(SOURCE_ROOT / "seal_initializer.py"),
            "--run-id", run, "--volume", volume, "--secret-dir", str(secret_dir),
        ]
        initialized = subprocess.run(command, capture_output=True, timeout=120)
        if initialized.returncode:
            raise RuntimeError("pinned seal initializer failed before wrong-PIN control")
        pin_path = secret_dir / "openbao-seal-pin"
        original = pin_path.read_bytes()
        if len(original) != 64 or stat.S_IMODE(pin_path.stat().st_mode) != 0o600:
            raise RuntimeError("original seal PIN custody invalid")
        config.write_text(
            'plugin_directory = "/opt/bgow/plugins"\n'
            'plugin "kms" "pkcs11" {\n  command = "openbao-plugin-kms-pkcs11"\n'
            '  sha256sum = "55245882727535579e710672f0eae1bcdddc846006db857baaa6e09e33d40faf"\n}\n'
            f'seal "pkcs11" {{\n  lib = "/usr/lib/softhsm/libsofthsm2.so"\n'
            f'  token_label = "{run}-openbao-seal"\n  pin = "file:///run/secrets/openbao-seal-pin"\n'
            '  key_label = "syn-openbao-seal"\n  mechanism = "0x1087"\n}\n'
            'storage "raft" {\n  path = "/bao/data"\n  node_id = "wrong-pin"\n}\n'
            'listener "tcp" {\n  address = "127.0.0.1:8200"\n  tls_disable = 1\n}\n'
            'api_addr = "http://127.0.0.1:8200"\n'
            'cluster_addr = "https://127.0.0.1:8201"\n', encoding="ascii",
        )
        config.chmod(0o600)
        # The same token/config must first work with its original PIN; otherwise
        # a failed wrong-PIN start would not establish the cause of refusal.
        start(container, volume, state, config, secret_dir)
        baseline = wait_status(container, True)
        if baseline.get("initialized") is not False or baseline.get("type") != "pkcs11":
            raise RuntimeError("valid-PIN baseline did not reach the pinned seal")
        init_result = docker(
            "exec", "-e", "BAO_ADDR=http://127.0.0.1:8200", container,
            "bao", "operator", "init", "-format=json", "-recovery-shares=1", "-recovery-threshold=1",
        )
        if init_result.returncode or not json.loads(init_result.stdout).get("root_token"):
            raise RuntimeError("valid-PIN baseline did not initialize OpenBao")
        del init_result
        unsealed = wait_status(container, True)
        if unsealed.get("initialized") is not True or unsealed.get("sealed") is not False:
            raise RuntimeError("valid-PIN baseline did not auto-unseal")
        assert_no_pin(container, original)
        docker("rm", "-f", container)
        wrong = os.urandom(32).hex().encode("ascii")
        while wrong == original:
            wrong = os.urandom(32).hex().encode("ascii")
        pin_path.write_bytes(wrong)
        if stat.S_IMODE(pin_path.stat().st_mode) != 0o600:
            raise RuntimeError("wrong PIN fixture lost 0600 mode")
        if subprocess.check_output(["stat", "-f", "-c", "%T", pin_path], text=True).strip() != "tmpfs":
            raise RuntimeError("wrong PIN fixture escaped tmpfs")
        start(container, volume, state, config, secret_dir)
        status = wait_status(container, False)
        if status.get("sealed") is False:
            raise RuntimeError("wrong seal PIN admitted OpenBao")
        assert_no_pin(container, original)
        assert_no_pin(container, wrong)
        docker("rm", "-f", container)
        pin_path.unlink()
        if pin_path.exists():
            raise RuntimeError("lost PIN fixture still has a credential")
        start(container, volume, state, config, secret_dir)
        status = wait_status(container, False)
        if status.get("sealed") is False:
            raise RuntimeError("lost seal PIN admitted the old run")
        assert_no_pin(container, original)
        docker("rm", "-f", container)

        rebuilt_root.mkdir(mode=0o700)
        rebuilt_state.mkdir(mode=0o700)
        fresh = subprocess.run([
            sys.executable, str(SOURCE_ROOT / "seal_initializer.py"),
            "--run-id", rebuilt_run, "--volume", rebuilt_volume,
            "--secret-dir", str(rebuilt_secrets),
        ], capture_output=True, timeout=120)
        if fresh.returncode:
            raise RuntimeError("fresh-run seal initializer failed after lost PIN")
        new_pin = (rebuilt_secrets / "openbao-seal-pin").read_bytes()
        if new_pin in (original, wrong) or rebuilt_volume == volume:
            raise RuntimeError("whole-run rebuild reused a seal credential or token")
        rebuilt_config.write_text(config.read_text().replace(run, rebuilt_run), encoding="ascii")
        rebuilt_config.chmod(0o600)
        start(rebuilt_container, rebuilt_volume, rebuilt_state, rebuilt_config, rebuilt_secrets)
        fresh_status = wait_status(rebuilt_container, True)
        if fresh_status.get("initialized") is not False or fresh_status.get("type") != "pkcs11":
            raise RuntimeError("fresh run did not start on its new seal token")
        rebuilt_init = docker(
            "exec", "-e", "BAO_ADDR=http://127.0.0.1:8200", rebuilt_container,
            "bao", "operator", "init", "-format=json", "-recovery-shares=1", "-recovery-threshold=1",
        )
        if rebuilt_init.returncode or not json.loads(rebuilt_init.stdout).get("root_token"):
            raise RuntimeError("fresh run could not initialize OpenBao")
        if wait_status(rebuilt_container, True).get("sealed") is not False:
            raise RuntimeError("fresh run did not auto-unseal")
        assert_no_pin(rebuilt_container, new_pin)
        report["tests"] = {
            "same_token_valid_pin_control": "PASS",
            "wrong_0600_tmpfs_pin_refused": "PASS",
            "lost_pin_refused_without_old_run_recovery": "PASS",
            "fresh_run_new_seal_token_and_pin_unsealed": "PASS",
            "no_seal_pin_in_inspect_logs_or_process": "PASS",
        }
        report["result"] = "PASS"
    except Exception as failure:
        report["failure"] = str(failure)
        raise
    finally:
        docker("rm", "-f", container)
        docker("rm", "-f", rebuilt_container)
        docker("volume", "rm", volume)
        docker("volume", "rm", rebuilt_volume)
        shutil.rmtree(root, ignore_errors=True)
        shutil.rmtree(rebuilt_root, ignore_errors=True)
        report["teardown"] = {
            "container_removed": absent(docker("inspect", container)),
            "seal_volume_removed": absent(docker("volume", "inspect", volume)),
            "private_state_removed": not root.exists(),
            "rebuilt_container_removed": absent(docker("inspect", rebuilt_container)),
            "rebuilt_volume_removed": absent(docker("volume", "inspect", rebuilt_volume)),
            "rebuilt_private_state_removed": not rebuilt_root.exists(),
        }
        if not all(report["teardown"].values()):
            report["result"] = "FAIL"
        args.evidence.parent.mkdir(parents=True, exist_ok=True)
        args.evidence.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
        if report["result"] == "FAIL" and "failure" not in report:
            raise RuntimeError("wrong-PIN control teardown failed")


if __name__ == "__main__":
    main()
