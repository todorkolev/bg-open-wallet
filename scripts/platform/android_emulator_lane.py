#!/usr/bin/env python3
"""Pinned KVM emulator lifecycle for DEC-030 synthetic qualification."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import signal
import subprocess
import sys
import time

from scripts.build.android_toolchain import SDK_PATHS, require_kvm, source_revision, tree_manifest

ROOT = Path(__file__).resolve().parents[2]
INPUT_CLASS = "HARDWARE_ACCELERATED_KVM_EMULATOR"
PACKAGE_IDS = (
    "build-tools;37.0.0",
    "platform-tools",
    "emulator",
    "platforms;android-37.0",
    "system-images;android-37.0;google_apis;x86_64",
)
APEX_CA = "/apex/com.android.conscrypt/cacerts"
PROBE_PACKAGE = "bg.openwallet.bleprobe"


def check(condition: bool, reason: str) -> None:
    if not condition:
        raise RuntimeError(reason)


def execute(*args: object, input: str | None = None, timeout: int = 120) -> str:
    result = subprocess.run([str(arg) for arg in args], input=input, text=True,
                            capture_output=True, timeout=timeout, check=False)
    if result.returncode:
        raise RuntimeError(f"COMMAND_FAILED:{list(map(str, args))}:{result.returncode}:{(result.stdout + result.stderr)[-500:]}")
    return result.stdout + result.stderr


def adb(sdk: Path, serial: str, *args: str, timeout: int = 120) -> str:
    return execute(sdk / "platform-tools/adb", "-s", serial, *args, timeout=timeout)


def ready(sdk: Path, serial: str, process: subprocess.Popen | None = None) -> dict[str, str]:
    deadline = time.monotonic() + 210
    while time.monotonic() < deadline:
        if process is not None and process.poll() is not None:
            raise RuntimeError(f"EMULATOR_EXITED_BEFORE_BOOT:{serial}:{process.returncode}")
        try:
            state = adb(sdk, serial, "get-state", timeout=10).strip()
            boot = adb(sdk, serial, "shell", "getprop", "sys.boot_completed", timeout=10).strip()
            if state == "device" and boot == "1":
                result = {
                    "serial": serial, "adb_state": state, "boot_completed": boot,
                    "api": adb(sdk, serial, "shell", "getprop", "ro.build.version.sdk").strip(),
                    "abi": adb(sdk, serial, "shell", "getprop", "ro.product.cpu.abi").strip(),
                    "qemu": adb(sdk, serial, "shell", "getprop", "ro.kernel.qemu").strip(),
                }
                check((result["api"], result["abi"], result["qemu"]) == ("37", "x86_64", "1"),
                      f"EMULATOR_IDENTITY:{serial}")
                return result
        except (RuntimeError, subprocess.TimeoutExpired):
            pass
        time.sleep(2)
    raise RuntimeError(f"EMULATOR_NOT_READY:{serial}")


def pins(sdk: Path) -> tuple[str, list[dict[str, str]]]:
    lock_path = ROOT / "scripts/build/toolchains.lock.json"
    lock_bytes = lock_path.read_bytes()
    locked = {
        row["package_id"]: row
        for row in json.loads(lock_bytes)["android_foundation"]["sdk_packages"]
    }
    packages = []
    for package_id in PACKAGE_IDS:
        row = locked[package_id]
        installed = sdk / SDK_PATHS[package_id]
        revision = source_revision(installed / "source.properties")
        count, digest = tree_manifest(installed)
        check(revision == row["revision"] and
              (count, digest) == (row["tree_entries"], row["tree_sha256"]),
              f"EMULATOR_SDK_PIN_DRIFT:{package_id}")
        packages.append({
            "package_id": package_id, "revision": revision,
            "archive_sha256": row["archive_sha256"], "tree_sha256": digest,
        })
    return hashlib.sha256(lock_bytes).hexdigest(), packages


def log_until(sdk: Path, serial: str, required: tuple[str, ...], timeout: int = 40) -> str:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        output = adb(sdk, serial, "logcat", "-d", "-s", "BGOW_BLE:I", "*:S", timeout=15)
        if any("EXCEPTION " in line or "_FAIL" in line or "UNAVAILABLE" in line or
               "OS_CA_MISSING" in line for line in output.splitlines() if "BGOW_BLE:" in line):
            raise RuntimeError(f"EMULATOR_PROBE_FAILED:{serial}:{output[-1200:]}")
        if all(marker in output for marker in required):
            return output
        time.sleep(1)
    raise RuntimeError(f"EMULATOR_PROBE_TIMEOUT:{serial}:{output[-1200:]}")


def ca_identity(root_pem: Path) -> tuple[str, str]:
    check(root_pem.is_file() and not root_pem.is_symlink(), "EMULATOR_ROOT_MISSING")
    subject_hash = execute("openssl", "x509", "-in", root_pem, "-subject_hash_old", "-noout").strip()
    check(re.fullmatch("[0-9a-f]{8}", subject_hash) is not None, "EMULATOR_CA_HASH")
    der = subprocess.run(["openssl", "x509", "-in", str(root_pem), "-outform", "der"],
                         check=True, capture_output=True, timeout=20).stdout
    return subject_hash, hashlib.sha256(der).hexdigest()


def zygote_pid(sdk: Path, serial: str) -> str:
    deadline = time.monotonic() + 40
    while time.monotonic() < deadline:
        for name in ("zygote", "zygote64"):
            try:
                pid = adb(sdk, serial, "shell", "pidof", name, timeout=10).strip()
                if re.fullmatch(r"[0-9]+", pid):
                    return pid
            except (RuntimeError, subprocess.TimeoutExpired):
                pass
        time.sleep(1)
    raise RuntimeError(f"EMULATOR_ZYGOTE_MISSING:{serial}")


def install_ca(sdk: Path, serial: str, run_id: str, root_pem: Path, subject_hash: str) -> None:
    check(re.fullmatch(r"[a-z0-9]{8,32}", run_id) is not None and
          re.fullmatch(r"[0-9a-f]{8}", subject_hash) is not None,
          "EMULATOR_CA_INPUT_INVALID")
    adb(sdk, serial, "root")
    ready(sdk, serial)
    location = f"/data/local/tmp/bgow-{run_id}"
    ca_file = f"{APEX_CA}/{subject_hash}.0"
    q_ca = shlex.quote(ca_file)
    check(adb(sdk, serial, "shell",
              f"if [ -e {q_ca} ]; then echo present; else echo absent; fi").strip() == "absent",
          "EMULATOR_CA_HASH_COLLISION")
    adb(sdk, serial, "shell", "mkdir", "-p", shlex.quote(f"{location}/cacerts"))
    adb(sdk, serial, "push", str(root_pem), f"{location}/root.pem")
    adb(sdk, serial, "shell", "cp", "-a", shlex.quote(f"{APEX_CA}/."), shlex.quote(f"{location}/cacerts/"))
    adb(sdk, serial, "shell", "cp", shlex.quote(f"{location}/root.pem"), shlex.quote(f"{location}/cacerts/{subject_hash}.0"))
    adb(sdk, serial, "shell", "chmod", "644", shlex.quote(f"{location}/cacerts/{subject_hash}.0"))
    zygote = zygote_pid(sdk, serial)
    adb(sdk, serial, "shell", "nsenter", "-t", zygote, "-m", "--", "mount", "--bind",
        shlex.quote(f"{location}/cacerts"), APEX_CA)
    remote = adb(sdk, serial, "shell", "nsenter", "-t", zygote, "-m", "--",
                 "sha256sum", q_ca).split()[0]
    check(remote == hashlib.sha256(root_pem.read_bytes()).hexdigest(), "EMULATOR_CA_INSTALL_BYTES")


def remove_ca(sdk: Path, serial: str, run_id: str, subject_hash: str) -> None:
    check(re.fullmatch(r"[a-z0-9]{8,32}", run_id) is not None and
          re.fullmatch(r"[0-9a-f]{8}", subject_hash) is not None,
          "EMULATOR_CA_INPUT_INVALID")
    location = f"/data/local/tmp/bgow-{run_id}"
    zygote = zygote_pid(sdk, serial)
    adb(sdk, serial, "shell", "nsenter", "-t", zygote, "-m", "--", "umount", APEX_CA)
    adb(sdk, serial, "shell", "rm", "-rf", shlex.quote(location))
    q_loc = shlex.quote(location)
    q_ca = shlex.quote(f"{APEX_CA}/{subject_hash}.0")
    check(adb(sdk, serial, "shell",
              f"if [ -e {q_loc} ] || [ -e {q_ca} ]; then echo present; else echo absent; fi").strip() == "absent",
          "EMULATOR_CA_RESIDUE")


def probe_network(sdk: Path, serial: str, apk: Path, host: str, address: str, root_der_sha: str) -> str:
    adb(sdk, serial, "install", "-g", "--no-incremental", str(apk))
    adb(sdk, serial, "logcat", "-c")
    adb(sdk, serial, "shell", "am", "start", "-n", f"{PROBE_PACKAGE}/.BleProbeActivity",
        "--es", "role", "network", "--es", "rootsha", shlex.quote(root_der_sha),
        "--es", "host", shlex.quote(host), "--es", "address", shlex.quote(address))
    return log_until(sdk, serial, (f"DNS_RESULT host={host} address={address}",
                                   f"OS_CA_FOUND sha256={root_der_sha}"))


def probe_ble(sdk: Path, first: str, second: str) -> None:
    for serial in (first, second):
        adb(sdk, serial, "shell", "am", "force-stop", PROBE_PACKAGE)
        adb(sdk, serial, "logcat", "-c")
    adb(sdk, first, "shell", "am", "start", "-n", f"{PROBE_PACKAGE}/.BleProbeActivity",
        "--es", "role", "advertise")
    log_until(sdk, first, ("GATT_SERVICE_ADDED status=0", "ADVERTISE_OK"))
    adb(sdk, second, "shell", "am", "start", "-n", f"{PROBE_PACKAGE}/.BleProbeActivity",
        "--es", "role", "scan")
    log_until(sdk, second, ("SCAN_STARTED", "SCAN_OK", "GATT_CONNECTED",
                            "GATT_SERVICE_DISCOVERED"))


def start(args: argparse.Namespace) -> None:
    sdk = args.sdk.resolve()
    jdk = args.jdk.resolve()
    run_dir = args.run_dir.resolve()
    check(not args.run_dir.is_symlink() and not run_dir.exists(), "EMULATOR_RUN_DIRECTORY_EXISTS")
    check(args.count in (1, 2) and args.port_base % 2 == 0, "EMULATOR_COUNT_OR_PORT")
    check(re.fullmatch("[a-z0-9]{8,32}", args.run_id) is not None, "EMULATOR_RUN_ID")
    check(re.fullmatch(r"[a-z0-9.-]+\.bg-open-wallet\.test", args.dns_host) is not None,
          "EMULATOR_DNS_HOST")
    check(re.fullmatch(r"[0-9.]+", args.dns_server) and re.fullmatch(r"[0-9.]+", args.dns_address),
          "EMULATOR_DNS_ADDRESS")
    import ipaddress
    ipaddress.IPv4Address(args.dns_server)
    ipaddress.IPv4Address(args.dns_address)
    free = shutil.disk_usage(run_dir.parent).free
    check(free >= (10 + args.count * 6) * 1024**3, "EMULATOR_DISK_RESERVE")
    require_kvm()
    lock_sha, packages = pins(sdk)
    acceleration = execute(sdk / "emulator/emulator", "-accel-check")
    kvm_line = next((line.strip() for line in acceleration.splitlines()
                     if line.strip().startswith("KVM")), "")
    check("installed and usable" in kvm_line, "EMULATOR_KVM_ACCELERATION")
    subject_hash, root_der_sha = ca_identity(args.root_pem)
    run_dir.mkdir(parents=True, mode=0o700)
    avd_home = run_dir / "avd"
    avd_home.mkdir()
    os.environ.update({
        "JAVA_HOME": str(jdk), "ANDROID_HOME": str(sdk),
        "ANDROID_SDK_ROOT": str(sdk), "ANDROID_AVD_HOME": str(avd_home),
        "ANDROID_TMP": str(run_dir / "tmp"),
        "PATH": f"{jdk / "bin"}:{os.environ["PATH"]}",
    })
    (run_dir / "tmp").mkdir()
    state = {
        "sdk": str(sdk), "run_id": args.run_id, "root_hash": subject_hash,
        "toolchain_lock_sha256": lock_sha, "packages": packages,
        "instances": [], "dns_server": args.dns_server,
        "dns_host": args.dns_host, "dns_address": args.dns_address,
        "root_der_sha256": root_der_sha, "kvm": kvm_line,
    }
    state_path = run_dir / "state.json"
    state_path.write_text(json.dumps(state, sort_keys=True))
    try:
        for index in range(args.count):
            name = f"bgow_{args.run_id}_{index}"
            serial = f"emulator-{args.port_base + index * 2}"
            check(serial not in execute(sdk / "platform-tools/adb", "devices"),
                  f"EMULATOR_PORT_IN_USE:{serial}")
            execute(sdk / "cmdline-tools/latest/bin/avdmanager", "create", "avd",
                    "-n", name, "-k", "system-images;android-37.0;google_apis;x86_64",
                    "--force", input="no\n")
            with (run_dir / f"{name}.log").open("w") as log:
                process = subprocess.Popen(
                    [str(sdk / "emulator/emulator"), "-avd", name,
                     "-port", str(args.port_base + index * 2), "-no-window",
                     "-no-audio", "-no-boot-anim", "-no-snapshot", "-accel", "on",
                     "-gpu", "swiftshader_indirect", "-dns-server", args.dns_server],
                    stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                    start_new_session=True,
                )
            start_ticks = _proc_start_ticks(process.pid)
            state["instances"].append({
                "name": name,
                "serial": serial,
                "pid": process.pid,
                **({"start_ticks": start_ticks} if start_ticks is not None else {}),
            })
            state_path.write_text(json.dumps(state, sort_keys=True))
            identity = ready(sdk, serial, process)
            state["instances"][-1]["identity"] = identity
            state_path.write_text(json.dumps(state, sort_keys=True))
        build_dir = run_dir / "probe-build"
        execute(sys.executable,
                ROOT / "integration/mobile/android-qualification/build_emulator_probe.py",
                sdk, jdk, build_dir, timeout=180)
        apk = build_dir / "emulator-probe.apk"
        state["probe_apk_sha256"] = hashlib.sha256(apk.read_bytes()).hexdigest()
        state_path.write_text(json.dumps(state, sort_keys=True))
        for instance in state["instances"]:
            install_ca(sdk, instance["serial"], args.run_id, args.root_pem, subject_hash)
            network_log = probe_network(sdk, instance["serial"], apk, args.dns_host,
                                        args.dns_address, root_der_sha)
            (run_dir / f"{instance["serial"]}-network.log").write_text(network_log)
        if len(state["instances"]) == 2:
            probe_ble(sdk, *(item["serial"] for item in state["instances"]))
            for instance in state["instances"]:
                ble_log = adb(sdk, instance["serial"], "logcat", "-d",
                              "-s", "BGOW_BLE:I", "*:S")
                (run_dir / f"{instance["serial"]}-ble.log").write_text(ble_log)
            state["ble"] = "ADVERTISE_SCAN_GATT_OK"
        else:
            state["ble"] = "NOT_RUN_ONE_INSTANCE"
        state["resolver"] = "VERIFIED_IN_EMULATOR"
        state["trust"] = "OS_CA_FOUND"
        state_path.write_text(json.dumps(state, sort_keys=True))
        print(f"EMULATOR_LANE_READY:{run_dir}")
    except BaseException:
        try:
            stop(run_dir, allow_partial=True)
        except Exception as cleanup_error:
            print(f"EMULATOR_CLEANUP_FAILED:{cleanup_error}", file=sys.stderr)
        raise


def _proc_start_ticks(pid: int) -> str | None:
    try:
        raw = (Path("/proc") / str(pid) / "stat").read_text()
    except (FileNotFoundError, ProcessLookupError, PermissionError):
        return None
    rparen = raw.rfind(")")
    if rparen < 0:
        return None
    fields = raw[rparen + 2:].split()
    return fields[19] if len(fields) > 19 else None


def _is_owned_process(pid: int, name: str, expected_start_ticks: str | None) -> bool:
    try:
        raw_cmdline = (Path("/proc") / str(pid) / "cmdline").read_bytes()
    except (FileNotFoundError, ProcessLookupError, PermissionError):
        return False
    if name.encode() not in raw_cmdline:
        return False
    if expected_start_ticks is not None:
        current_ticks = _proc_start_ticks(pid)
        if current_ticks != expected_start_ticks:
            return False
    return True


def _terminate_owned_process(pid: int, name: str, expected_start_ticks: str | None) -> None:
    if not _is_owned_process(pid, name, expected_start_ticks):
        return
    try:
        os.kill(pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if not _is_owned_process(pid, name, expected_start_ticks):
            return
        time.sleep(0.5)
    if _is_owned_process(pid, name, expected_start_ticks):
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            return
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            if not _is_owned_process(pid, name, expected_start_ticks):
                return
            time.sleep(0.2)


def stop(run_dir: Path, *, allow_partial: bool = False) -> Path:
    check(not run_dir.is_symlink(), "EMULATOR_RUN_SYMLINK")
    state_path = run_dir / "state.json"
    check(state_path.is_file() and not state_path.is_symlink(), "EMULATOR_STATE_MISSING")
    state = json.loads(state_path.read_text())
    check(re.fullmatch("[a-z0-9]{8,32}", state["run_id"]) is not None and
          re.fullmatch("[0-9a-f]{8}", state["root_hash"]) is not None,
          "EMULATOR_STATE_IDENTITY")
    sdk = Path(state["sdk"])
    errors = []
    identities = []
    for instance in state["instances"]:
        serial = instance["serial"]
        check(re.fullmatch(r"emulator-[0-9]+", serial) is not None, "EMULATOR_STATE_SERIAL")
        pid = instance["pid"]
        check(isinstance(pid, int) and not isinstance(pid, bool) and pid > 0, "EMULATOR_STATE_PID")
        start_ticks = instance.get("start_ticks")
        try:
            if "identity" in instance:
                identities.append(instance["identity"])
            owned_process = _is_owned_process(pid, instance["name"], start_ticks)
            adb_online = False
            if owned_process:
                try:
                    adb_online = adb(sdk, serial, "get-state", timeout=10).strip() == "device"
                except Exception:
                    adb_online = False
            if owned_process and adb_online:
                try:
                    avd_name = adb(sdk, serial, "emu", "avd", "name", timeout=10).splitlines()
                    check(avd_name and avd_name[0].strip() == instance["name"], f"EMULATOR_AVD_MISMATCH:{serial}")
                    try:
                        remove_ca(sdk, serial, state["run_id"], state["root_hash"])
                    except Exception as error:
                        if not allow_partial:
                            errors.append(f"CA_RESIDUE:{serial}:{error}")
                    try:
                        adb(sdk, serial, "uninstall", PROBE_PACKAGE, timeout=30)
                    except Exception as error:
                        if not allow_partial:
                            errors.append(f"APK_RESIDUE:{serial}:{error}")
                    adb(sdk, serial, "emu", "kill", timeout=20)
                    deadline = time.monotonic() + 30
                    while time.monotonic() < deadline:
                        devices = execute(sdk / "platform-tools/adb", "devices")
                        if serial not in devices:
                            break
                        time.sleep(1)
                    check(serial not in execute(sdk / "platform-tools/adb", "devices"),
                          f"EMULATOR_ADB_RESIDUE:{serial}")
                finally:
                    if _is_owned_process(pid, instance["name"], start_ticks):
                        _terminate_owned_process(pid, instance["name"], start_ticks)
            elif owned_process:
                _terminate_owned_process(pid, instance["name"], start_ticks)
            check(not _is_owned_process(pid, instance["name"], start_ticks),
                  f"EMULATOR_PROCESS_RESIDUE:{serial}")
        except Exception as error:
            errors.append(f"EMULATOR_TEARDOWN:{serial}:{error}")
    check(not errors, ";".join(errors))
    shutil.rmtree(run_dir / "avd")
    if allow_partial:
        print(f"EMULATOR_LANE_ABORTED:{run_dir}")
        return run_dir / "emulator-receipt.json"
    receipt = {
        "schema_version": 1, "input_class": INPUT_CLASS, "assurance_claim": "NONE",
        "production_use": "PROHIBITED", "toolchain_lock_sha256": state["toolchain_lock_sha256"],
        "packages": state["packages"], "kvm": state["kvm"], "instances": identities,
        "run_id": state["run_id"], "root_der_sha256": state["root_der_sha256"],
        "probe_apk_sha256": state["probe_apk_sha256"], "dns_server": state["dns_server"],
        "dns_host": state["dns_host"], "dns_address": state["dns_address"],
        "ble": state.get("ble", "NOT_RUN"), "resolver": state.get("resolver", "NOT_VERIFIED"),
        "trust": state.get("trust", "NOT_VERIFIED"), "teardown": "VERIFIED_REMOVED",
    }
    output = run_dir / "emulator-receipt.json"
    output.write_text(json.dumps(receipt, sort_keys=True, separators=(",", ":")) + "\n")
    print(f"EMULATOR_LANE_STOPPED:{output}")
    return output


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=("start", "stop", "smoke"))
    parser.add_argument("--sdk", type=Path)
    parser.add_argument("--jdk", type=Path)
    parser.add_argument("--run-dir", type=Path, required=True)
    parser.add_argument("--run-id", default="bgow83a1")
    parser.add_argument("--count", type=int, default=1)
    parser.add_argument("--port-base", type=int, default=5554)
    parser.add_argument("--dns-server")
    parser.add_argument("--dns-host", default="wallet.bg-open-wallet.test")
    parser.add_argument("--dns-address")
    parser.add_argument("--root-pem", type=Path)
    args = parser.parse_args()
    try:
        if args.action == "stop":
            stop(args.run_dir)
        else:
            check(all((args.sdk, args.jdk, args.dns_server, args.dns_address, args.root_pem)),
                  "EMULATOR_START_INPUTS_MISSING")
            start(args)
            if args.action == "smoke":
                stop(args.run_dir)
        return 0
    except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as error:
        print(f"EMULATOR_LANE_FAILED:{error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
